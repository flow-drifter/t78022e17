//! `github` against a local fake of github.com, api.github.com and raw.githubusercontent.com
//! (build-and-test.md §5 "Download modules"): recorded `ls-refs` replies, the trees, commits and
//! contents APIs, blob checks, rate-limit replies, a jsDelivr `@latest` URL, several feeds of one
//! provider, a head move changing one of them, a feed left out of a check catching up after the
//! head moved on, a truncated tree walked within its budget and one that can't finish, and a
//! file deleted from the repository.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use serde_json::json;

use sha1::Digest as _;

use super::*;
use picket_provider_sdk::download::CooldownGate;
use picket_provider_sdk::download::{HttpError, LastRun};
use picket_provider_sdk::testkit::{
    Reply, ReplyBody, Seen, Staging, TestClient, TestServer, cancel_while_reading,
};

/// A recorded `ls-refs` answer (protocol v2) from github.com for `ref-prefix HEAD` with
/// `symrefs`, as captured; the object id is substituted.
const LS_REFS_HEAD: &str = include_str!("ls-refs-head.txt");

#[derive(Default)]
struct Repo {
    head: String,
    /// commit → (path → body).
    trees: HashMap<String, BTreeMap<String, String>>,
    /// Commits API items, newest first.
    commits: Vec<serde_json::Value>,
    /// Serve another body than the blob hash says.
    corrupt: bool,
    /// The recursive tree answer is truncated.
    truncated: bool,
    rate_limit: Option<Reply>,
    /// The account it belongs to, for a config with `known`.
    account: u64,
    /// It has another name now: the API leads from the old one to its number.
    renamed: bool,
}

const NUMBER: u64 = 485261484;
const ACCOUNT: u64 = 104343908;

fn blob_sha(body: &str) -> String {
    let mut h = sha1::Sha1::new();
    h.update(format!("blob {}\0", body.len()).as_bytes());
    h.update(body.as_bytes());
    hex::encode(h.finalize())
}

/// A tree id for a directory of a commit (`<commit>:<dir>` hashed).
fn tree_sha(commit: &str, dir: &str) -> String {
    let mut h = sha1::Sha1::new();
    h.update(format!("{commit}:{dir}").as_bytes());
    hex::encode(h.finalize())
}

fn pkt(line: &str) -> String {
    format!("{:04x}{line}", line.len() + 4)
}

/// The entries of one directory of a commit's tree: its files and its subdirectories.
fn dir_entries(files: &BTreeMap<String, String>, commit: &str, dir: &str) -> Vec<serde_json::Value> {
    let prefix = if dir.is_empty() {
        String::new()
    } else {
        format!("{dir}/")
    };
    let mut out = Vec::new();
    let mut subdirs = std::collections::BTreeSet::new();
    for (path, body) in files {
        let Some(rest) = path.strip_prefix(&prefix) else {
            continue;
        };
        match rest.split_once('/') {
            None => out.push(json!({"path": rest, "type": "blob", "mode": "100644", "sha": blob_sha(body)})),
            Some((d, _)) => {
                subdirs.insert(d.to_string());
            }
        }
    }
    for d in subdirs {
        let full = if dir.is_empty() {
            d.clone()
        } else {
            format!("{dir}/{d}")
        };
        out.push(json!({"path": d, "type": "tree", "mode": "040000", "sha": tree_sha(commit, &full)}));
    }
    out
}

fn handler(repo: Arc<Mutex<Repo>>) -> impl Fn(&Seen) -> Reply + Send + Sync + 'static {
    move |s: &Seen| {
        let r = repo.lock().unwrap();
        if let Some(rl) = &r.rate_limit {
            return rl.clone();
        }
        match s.host.as_str() {
            "github.com" => {
                assert_eq!(s.path, "/hagezi/dns-blocklists.git/git-upload-pack");
                assert_eq!(s.header("git-protocol"), Some("version=2"));
                let body = String::from_utf8_lossy(&s.body).into_owned();
                let answer = if body.contains("ref-prefix HEAD") {
                    LS_REFS_HEAD.replace("{OID}", &r.head)
                } else if body.contains("ref-prefix refs/heads/main") {
                    format!(
                        "{}{}0000",
                        pkt(&format!("{}000000 refs/heads/main-old\n", &r.head[..34])),
                        pkt(&format!("{} refs/heads/main\n", r.head))
                    )
                } else {
                    "0000".into()
                };
                Reply::ok(answer).header("content-type", "application/x-git-upload-pack-result")
            }
            "api.github.com" => {
                let by_number = format!("/repositories/{NUMBER}");
                let by_name = s.path.strip_prefix("/repos/hagezi/dns-blocklists");
                if let Some(rest) = by_name.filter(|_| r.renamed) {
                    let to = format!("https://api.github.com{by_number}{rest}");
                    return Reply::status(301).header("location", &to);
                }
                let rest = by_name.or_else(|| s.path.strip_prefix(&by_number)).unwrap();
                if rest.is_empty() {
                    return Reply::ok(json!({"id": NUMBER, "owner": {"id": r.account}}).to_string());
                }
                let rest = &rest[1..];
                if rest == "commits" {
                    // GitHub's defaults where the query names none: the first page, of 30.
                    let query = s.query.as_deref().unwrap_or_default();
                    let number = |name: &str, default: usize| {
                        let named = query.split('&').find_map(|p| p.strip_prefix(name));
                        named.map_or(default, |n| n.parse().unwrap())
                    };
                    let (page, size) = (number("page=", 1), number("per_page=", 30));
                    let commits: Vec<_> = r.commits.iter().skip((page - 1) * size).take(size).collect();
                    return Reply::ok(serde_json::to_string(&commits).unwrap())
                        .header("content-type", "application/json");
                }
                if let Some(sha) = rest.strip_prefix("git/trees/") {
                    let recursive = s.query.as_deref().is_some_and(|q| q.contains("recursive=1"));
                    // Find the commit and directory this sha names.
                    for (commit, files) in &r.trees {
                        if sha == commit {
                            if recursive {
                                let all: Vec<serde_json::Value> = if r.truncated {
                                    dir_entries(files, commit, "")
                                } else {
                                    files
                                        .iter()
                                        .map(|(p, b)| json!({"path": p, "type": "blob", "mode": "100644", "sha": blob_sha(b)}))
                                        .collect()
                                };
                                return Reply::ok(
                                    json!({"sha": sha, "tree": all, "truncated": r.truncated}).to_string(),
                                )
                                .header("content-type", "application/json");
                            }
                            return Reply::ok(json!({"sha": sha, "tree": dir_entries(files, commit, ""), "truncated": false}).to_string())
                                .header("content-type", "application/json");
                        }
                        let dirs: std::collections::BTreeSet<String> = files
                            .keys()
                            .flat_map(|p| {
                                let segs: Vec<&str> = p.split('/').collect();
                                (1..segs.len())
                                    .map(move |i| segs[..i].join("/"))
                                    .collect::<Vec<_>>()
                            })
                            .collect();
                        for d in dirs {
                            if tree_sha(commit, &d) == sha {
                                return Reply::ok(json!({"sha": sha, "tree": dir_entries(files, commit, &d), "truncated": false}).to_string())
                                    .header("content-type", "application/json");
                            }
                        }
                    }
                    return Reply::status(404);
                }
                let path = rest.trim_start_matches("contents/").to_string();
                let q = s.query.clone().unwrap_or_default();
                let commit = q.trim_start_matches("ref=").to_string();
                match r.trees.get(&commit).and_then(|t| t.get(&path)) {
                    Some(b) => Reply::ok(
                        json!({"type": "file", "sha": blob_sha(b), "size": b.len(), "content": ""})
                            .to_string(),
                    )
                    .header("content-type", "application/json"),
                    None => Reply::status(404),
                }
            }
            "raw.githubusercontent.com" => {
                let rest = s.path.trim_start_matches("/hagezi/dns-blocklists/");
                let (commit, path) = rest.split_once('/').unwrap();
                match r.trees.get(commit).and_then(|t| t.get(path)) {
                    Some(b) if r.corrupt => Reply::ok(format!("{b}tampered\n")),
                    Some(b) => Reply::ok(b.clone()),
                    None => Reply::status(404),
                }
            }
            _ => Reply::status(404),
        }
    }
}

async fn fake() -> (TestServer, Arc<Mutex<Repo>>) {
    let repo = Arc::new(Mutex::new(Repo::default()));
    let srv = TestServer::start(
        &["github.com", "api.github.com", "raw.githubusercontent.com"],
        handler(repo.clone()),
    )
    .await;
    (srv, repo)
}

fn commit(sha: &str, date: &str, root: bool) -> serde_json::Value {
    let parents = if root { json!([]) } else { json!([{"sha": "p"}]) };
    json!({"sha": sha, "commit": {"committer": {"date": date}, "author": {"date": date}}, "parents": parents})
}

fn ctx(opts: &Arc<TestClient>, dir: &std::path::Path, last_ok: Option<Timestamp>) -> Ctx {
    Ctx::new(opts.clone(), "hagezi", dir, 1 << 20, Default::default()).with_now(Timestamp::now(), last_ok)
}

/// Sets the head to `head` with these files.
fn set(repo: &Arc<Mutex<Repo>>, head: &str, files: &[(&str, &str)]) {
    let mut r = repo.lock().unwrap();
    r.head = head.into();
    r.trees.insert(
        head.into(),
        files
            .iter()
            .map(|(p, b)| (p.to_string(), b.to_string()))
            .collect(),
    );
}

const H1: &str = "1111111111111111111111111111111111111111";
const H2: &str = "2222222222222222222222222222222222222222";
const H3: &str = "3333333333333333333333333333333333333333";

fn cfg() -> serde_json::Value {
    json!({"owner": "hagezi", "repo": "dns-blocklists", "token": "ghp_testtoken123"})
}

fn fc(file: &str, last: Option<&LastRun>) -> FileCheck {
    FileCheck {
        file: file.into(),
        last: last.cloned(),
    }
}

fn last_of(o: &Result<CheckOutcome, CheckError>, prev: Option<&LastRun>) -> LastRun {
    match o {
        Ok(CheckOutcome::Changed {
            updated_at,
            version,
            state,
            ..
        }) => LastRun {
            updated_at: *updated_at,
            version: version.clone(),
            state: state.clone(),
        },
        Ok(CheckOutcome::Unchanged { state: Some(s), .. }) => LastRun {
            state: s.clone(),
            ..prev.unwrap().clone()
        },
        Ok(CheckOutcome::Unchanged { state: None, .. }) => prev.unwrap().clone(),
        Err(e) => panic!("{e}"),
    }
}

fn kind(o: &Result<CheckOutcome, CheckError>) -> &'static str {
    match o {
        Ok(CheckOutcome::Changed { .. }) => "changed",
        Ok(CheckOutcome::Unchanged { method, .. }) => method,
        Err(CheckError::Missing) => "missing",
        Err(CheckError::NothingDownloaded) => "nothing_downloaded",
        Err(CheckError::RateLimited { .. }) => "rate_limited",
        Err(CheckError::RouteUnavailable(_)) => "route_unavailable",
        Err(CheckError::OverDownloadLimit(_)) => "over_download_limit",
        Err(CheckError::Failed(_)) => "failed",
    }
}

/// The config as Core gives it for a preset's repository.
fn known() -> serde_json::Value {
    json!({"owner": "hagezi", "repo": "dns-blocklists", "known": {"account": ACCOUNT, "no_older": true}})
}

const TIF: &str = "adblock/tif.txt";

async fn check(srv: &TestServer, cfg: &Value, last: Option<&LastRun>) -> Result<ProviderCheck, CheckError> {
    let d = Staging::new();
    srv.clear();
    let ctx = ctx(&srv.client(), d.path(), None);
    Module.check(&ctx, cfg, None, &[fc(TIF, last)], &[]).await
}

/// A preset's repository is asked whose it is before anything is read at a new head, also by a provider
/// whose lists are from before that, and then asked for by its number. Nothing is taken from another
/// account's.
#[tokio::test]
async fn a_repository_of_another_account_is_not_read() {
    let (srv, repo) = fake().await;
    set(&repo, H1, &[(TIF, "||a.example^\n")]);
    repo.lock().unwrap().commits = vec![commit(H1, "2026-12-31T08:00:00Z", true)];
    let mut before = known();
    before.as_object_mut().unwrap().remove("known");
    let pc = check(&srv, &before, None).await.unwrap();
    let last = last_of(&pc.files[0].1, None);

    repo.lock().unwrap().account = 1;
    // At the same head too, where the files are still to be listed.
    let e = check(&srv, &known(), Some(&last)).await.unwrap_err();
    assert!(e.to_string().contains("belongs to account 1 now"), "{e}");
    set(&repo, H2, &[(TIF, "||google.com^\n")]);
    for last in [Some(&last), None] {
        let e = check(&srv, &known(), last).await.unwrap_err();
        let CheckError::Failed(e) = e else { panic!("{e}") };
        assert!(e.is::<picket_git::OtherAccount>(), "{e}");
        let paths: Vec<String> = srv.seen().into_iter().map(|s| s.path).collect();
        assert_eq!(paths[1..], ["/repos/hagezi/dns-blocklists"]);
    }
    let d = Staging::new();
    let (ctx, cfg) = (ctx(&srv.client(), d.path(), None), known());
    assert!(Module.history(&ctx, &cfg, TIF).await.is_err());

    {
        let mut r = repo.lock().unwrap();
        r.account = ACCOUNT;
        r.commits = vec![commit(H2, "2026-12-31T09:00:00Z", true)];
    }
    let pc = check(&srv, &known(), Some(&last)).await.unwrap();
    assert_eq!(kind(&pc.files[0].1), "changed");
    let seen = srv.seen();
    let api: Vec<&Seen> = seen.iter().filter(|s| s.host == "api.github.com").collect();
    let by_number = format!("/repositories/{NUMBER}/");
    assert!(api.len() == 3 && api[1..].iter().all(|s| s.path.starts_with(&by_number)));
}

/// A repository that the same account renamed is read on. A token isn't sent along the redirect.
#[tokio::test]
async fn a_renamed_repository_of_the_account() {
    let (srv, repo) = fake().await;
    set(&repo, H1, &[(TIF, "||a.example^\n")]);
    {
        let mut r = repo.lock().unwrap();
        (r.account, r.renamed) = (ACCOUNT, true);
    }
    let mut cfg = known();
    cfg["token"] = json!("ghp_testtoken123");
    let pc = check(&srv, &cfg, None).await.unwrap();
    assert_eq!(kind(&pc.files[0].1), "changed");
    let seen = srv.seen();
    assert_eq!(seen[1].path, "/repos/hagezi/dns-blocklists");
    assert!(seen[1].header("authorization").is_some());
    assert_eq!(seen[2].path, format!("/repositories/{NUMBER}"));
    assert!(seen[2].header("authorization").is_none());
}

/// Of a preset with two sources, the same content under an older commit is unchanged, and other content
/// with an older commit is left alone, without a download.
#[tokio::test]
async fn older_content_is_left_alone() {
    let (srv, repo) = fake().await;
    set(&repo, H1, &[(TIF, "||a.example^\n")]);
    repo.lock().unwrap().account = ACCOUNT;
    let last = |body: &str| LastRun {
        updated_at: "2026-12-31T08:16:50Z".parse().unwrap(),
        version: blob_sha(body),
        state: json!({"head": H3, "blob": blob_sha(body)}),
    };
    for commits in [vec![commit(H1, "2026-12-31T08:12:29Z", true)], vec![]] {
        repo.lock().unwrap().commits = commits;
        let same = last("||a.example^\n");
        let pc = check(&srv, &known(), Some(&same)).await.unwrap();
        assert_eq!(kind(&pc.files[0].1), "tree");
        let other = last("||newer.example^\n");
        let pc = check(&srv, &known(), Some(&other)).await.unwrap();
        assert_eq!(kind(&pc.files[0].1), picket_git::OLDER);
        assert!(srv.seen().iter().all(|s| s.host != "raw.githubusercontent.com"));
    }
}

#[test]
fn what_a_preset_knows_is_no_setting() {
    assert!(Module.normalize_config(&known()).unwrap_err().contains("known"));
    let schema = serde_json::to_string(&Module.config_schema()).unwrap();
    assert!(!schema.contains("known"), "{schema}");
}

/// Several feeds of one provider: one `ls-refs`, one tree (with the listing), then commits and a
/// download per changed file; a head move that changes one file downloads only that one; the
/// same head is one `ls-refs` and nothing else.
#[tokio::test]
async fn several_feeds_one_ls_refs_and_a_head_move_changing_one() {
    let (srv, repo) = fake().await;
    let d = Staging::new();
    let opts = srv.client();
    let m = Module;
    set(
        &repo,
        H1,
        &[
            ("adblock/tif.txt", "||a.example^\n"),
            ("adblock/ultimate.txt", "||u.example^\n"),
            ("hosts/tif.txt", "0.0.0.0 a.example\n"),
        ],
    );
    repo.lock().unwrap().commits = vec![commit(H1, "2026-11-20T10:00:00Z", false)];
    let pc = m
        .check(
            &ctx(&opts, d.path(), None),
            &cfg(),
            None,
            &[fc("adblock/tif.txt", None), fc("adblock/ultimate.txt", None)],
            &["adblock/*.txt".into()],
        )
        .await
        .unwrap();
    assert_eq!(
        pc.files.iter().map(|(_, r)| kind(r)).collect::<Vec<_>>(),
        vec!["changed", "changed"]
    );
    let listing = pc.listing.clone().unwrap();
    assert!(listing.whole);
    assert_eq!(listing.files.len(), 3, "every blob, whatever select says");
    assert_eq!(pc.state["listed_head"], H1);
    let seen = srv.seen();
    assert_eq!(
        seen.iter().filter(|s| s.host == "github.com").count(),
        1,
        "one ls-refs"
    );
    assert_eq!(
        seen.iter().filter(|s| s.path.contains("/git/trees/")).count(),
        1,
        "one tree"
    );
    let raw: Vec<&Seen> = seen
        .iter()
        .filter(|s| s.host == "raw.githubusercontent.com")
        .collect();
    assert_eq!(raw.len(), 2);
    assert!(
        raw.iter().all(|s| s.path.contains(H1)),
        "by commit, never by branch"
    );
    for s in &seen {
        assert!(
            s.header("authorization").is_some(),
            "the token goes to {}",
            s.host
        );
    }
    let la = last_of(&pc.files[0].1, None);
    let lu = last_of(&pc.files[1].1, None);
    assert_eq!(la.state["head"], H1);
    assert_eq!(la.version, blob_sha("||a.example^\n"));
    let pstate = pc.state.clone();
    drop(pc);

    // The same head: one ls-refs, Unchanged for both, no listing.
    srv.clear();
    let pc = m
        .check(
            &ctx(&opts, d.path(), Some(Timestamp::now())),
            &cfg(),
            Some(&pstate),
            &[
                fc("adblock/tif.txt", Some(&la)),
                fc("adblock/ultimate.txt", Some(&lu)),
            ],
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        pc.files.iter().map(|(_, r)| kind(r)).collect::<Vec<_>>(),
        vec!["ls-refs", "ls-refs"]
    );
    assert!(pc.listing.is_none());
    assert_eq!(srv.seen().len(), 1);

    // The head moves and changes only ultimate.txt: tif is Unchanged with the new head in its
    // state; ultimate is Changed with its exact commit times.
    srv.clear();
    let lo = Timestamp::now() - jiff::SignedDuration::from_hours(1);
    set(
        &repo,
        H2,
        &[
            ("adblock/tif.txt", "||a.example^\n"),
            ("adblock/ultimate.txt", "||u.example^\n||v.example^\n"),
            ("hosts/tif.txt", "0.0.0.0 a.example\n"),
        ],
    );
    let t_new =
        picket_provider_sdk::time::format_secs(&(Timestamp::now() - jiff::SignedDuration::from_mins(5)));
    repo.lock().unwrap().commits = vec![
        commit(H2, &t_new, false),
        commit(H1, "2026-11-20T10:00:00Z", false),
    ];
    let pc = m
        .check(
            &ctx(&opts, d.path(), Some(lo)),
            &cfg(),
            Some(&pstate),
            &[
                fc("adblock/tif.txt", Some(&la)),
                fc("adblock/ultimate.txt", Some(&lu)),
            ],
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        pc.files.iter().map(|(_, r)| kind(r)).collect::<Vec<_>>(),
        vec!["tree", "changed"]
    );
    match &pc.files[1].1 {
        Ok(CheckOutcome::Changed { change_times, .. }) => {
            assert_eq!(change_times, &vec![ChangeTime::Exact(t_new.parse().unwrap())]);
        }
        o => panic!("{o:?}"),
    }
    let la2 = last_of(&pc.files[0].1, Some(&la));
    assert_eq!(la2.state["head"], H2);
    assert!(pc.listing.is_some(), "a head move lists again");
    let seen = srv.seen();
    assert_eq!(
        seen.iter()
            .filter(|s| s.host == "raw.githubusercontent.com")
            .count(),
        1,
        "only the changed file"
    );
    let q = seen
        .iter()
        .find(|s| s.path.ends_with("/commits"))
        .unwrap()
        .query
        .clone()
        .unwrap();
    assert!(
        q.contains(&format!("sha={H2}")) && q.contains("since=") && q.contains("path=adblock%2Fultimate.txt"),
        "{q}"
    );
}

/// A feed left out of checks (staged, disabled or failing) still sees every change since its own
/// last run: judged against its own head, never the provider's (the #56 bug).
#[tokio::test]
async fn a_feed_left_out_catches_up_after_the_head_moved_on() {
    let (srv, repo) = fake().await;
    let d = Staging::new();
    let opts = srv.client();
    let m = Module;
    set(&repo, H1, &[("a.txt", "a1\n"), ("b.txt", "b1\n")]);
    repo.lock().unwrap().commits = vec![commit(H1, "2026-11-20T10:00:00Z", false)];
    let pc = m
        .check(
            &ctx(&opts, d.path(), None),
            &cfg(),
            None,
            &[fc("a.txt", None), fc("b.txt", None)],
            &[],
        )
        .await
        .unwrap();
    let (la, lb) = (last_of(&pc.files[0].1, None), last_of(&pc.files[1].1, None));
    let ps = pc.state.clone();
    drop(pc);
    // b changes at H2; a check covering only a (b was busy) sees the head move.
    set(&repo, H2, &[("a.txt", "a1\n"), ("b.txt", "b2\n")]);
    let pc = m
        .check(
            &ctx(&opts, d.path(), Some(Timestamp::now())),
            &cfg(),
            Some(&ps),
            &[fc("a.txt", Some(&la))],
            &[],
        )
        .await
        .unwrap();
    let la2 = last_of(&pc.files[0].1, Some(&la));
    let ps2 = pc.state.clone();
    drop(pc);
    // H3 changes nothing for b; b is back in the check with its old (H1) state: Changed.
    set(
        &repo,
        H3,
        &[("a.txt", "a1\n"), ("b.txt", "b2\n"), ("c.txt", "c\n")],
    );
    let pc = m
        .check(
            &ctx(&opts, d.path(), Some(Timestamp::now())),
            &cfg(),
            Some(&ps2),
            &[fc("a.txt", Some(&la2)), fc("b.txt", Some(&lb))],
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        pc.files.iter().map(|(_, r)| kind(r)).collect::<Vec<_>>(),
        vec!["tree", "changed"]
    );
    match &pc.files[1].1 {
        Ok(CheckOutcome::Changed { file, .. }) => {
            assert_eq!(std::fs::read_to_string(file.path()).unwrap(), "b2\n")
        }
        o => panic!("{o:?}"),
    }
}

/// The commits query's `since` is a stored `updated_at` minus a day: it saturates, so a time at
/// the start of the timestamp range still checks. (Such a time can't be read back from storage
/// any more, since the strict RFC 3339 reader takes years 0000 to 9999 only; this guards the sum.
/// The range's end can't overflow here: the sum subtracts.)
#[tokio::test]
async fn a_last_run_at_the_range_start_still_checks() {
    let (srv, repo) = fake().await;
    let d = Staging::new();
    let opts = srv.client();
    let m = Module;
    set(&repo, H1, &[("a.txt", "a1\n")]);
    repo.lock().unwrap().commits = vec![commit(H1, "2026-11-20T10:00:00Z", false)];
    let pc = m
        .check(
            &ctx(&opts, d.path(), None),
            &cfg(),
            None,
            &[fc("a.txt", None)],
            &[],
        )
        .await
        .unwrap();
    let la = last_of(&pc.files[0].1, None);
    let ps = pc.state.clone();
    drop(pc);
    set(&repo, H2, &[("a.txt", "a2\n")]);
    repo.lock().unwrap().commits = vec![commit(H2, "2026-11-21T10:00:00Z", false)];
    let last = LastRun {
        updated_at: Timestamp::MIN,
        ..la
    };
    let pc = m
        .check(
            &ctx(&opts, d.path(), None),
            &cfg(),
            Some(&ps),
            &[fc("a.txt", Some(&last))],
            &[],
        )
        .await
        .unwrap();
    assert_eq!(kind(&pc.files[0].1), "changed");
}

/// A truncated tree is walked without `recursive`, only into directories a `select` pattern or
/// a feed's path reaches, within the budget: a listing limited to what `select` reaches.
#[tokio::test]
async fn a_truncated_tree_walked_within_its_budget() {
    let (srv, repo) = fake().await;
    let d = Staging::new();
    let opts = srv.client();
    let mut files: Vec<(String, String)> = vec![
        ("adblock/tif.txt".into(), "||a.example^\n".into()),
        ("adblock/pro.txt".into(), "||p.example^\n".into()),
        ("lists/x/list.json".into(), "{}".into()),
    ];
    // Many directories `select` doesn't reach: never walked.
    for i in 0..200 {
        files.push((format!("other{i}/f.txt"), "x\n".into()));
    }
    let refs: Vec<(&str, &str)> = files.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    set(&repo, H1, &refs);
    repo.lock().unwrap().truncated = true;
    repo.lock().unwrap().commits = vec![commit(H1, "2026-11-20T10:00:00Z", false)];
    let pc = Module
        .check(
            &ctx(&opts, d.path(), None),
            &cfg(),
            None,
            &[fc("lists/x/list.json", None)],
            &["adblock/*.txt".into()],
        )
        .await
        .unwrap();
    assert_eq!(kind(&pc.files[0].1), "changed", "the feed's path is reached");
    let l = pc
        .listing
        .clone()
        .expect("a listing limited to what select reaches");
    assert!(!l.whole);
    assert!(
        l.files.contains(&"adblock/tif.txt".to_string()) && l.files.contains(&"adblock/pro.txt".to_string())
    );
    assert!(
        !l.files.iter().any(|f| f.starts_with("other")),
        "unreachable directories aren't walked"
    );
    let trees = srv
        .seen()
        .iter()
        .filter(|s| s.path.contains("/git/trees/"))
        .count();
    assert!(trees <= 1 + WALK_BUDGET, "{trees}");
    assert!(
        srv.seen().iter().all(|s| !s.path.contains("/contents/")),
        "no contents call needed"
    );
}

/// A walk that can't finish within the budget gives no listing and reports it; the feeds'
/// files are resolved with the contents API instead (and a partial listing never makes a file
/// `Missing`: a 404 does).
#[tokio::test]
async fn a_truncated_tree_that_cant_be_walked() {
    let (srv, repo) = fake().await;
    let d = Staging::new();
    let opts = srv.client();
    let mut files: Vec<(String, String)> = vec![("lists/keep/list.json".into(), "{\"k\": 1}".into())];
    for i in 0..80 {
        files.push((format!("lists/l{i}/list.json"), "{}".into()));
    }
    let refs: Vec<(&str, &str)> = files.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    set(&repo, H1, &refs);
    repo.lock().unwrap().truncated = true;
    let c = ctx(&opts, d.path(), None);
    let pc = Module
        .check(
            &c,
            &cfg(),
            None,
            &[fc("lists/keep/list.json", None), fc("lists/gone/list.json", None)],
            &["lists/*/list.json".into()],
        )
        .await
        .unwrap();
    assert!(pc.listing.is_none(), "a walk that can't finish gives no listing");
    assert!(c.take_listing_incomplete().is_some(), "and says so");
    assert_eq!(pc.state.get("listed_head"), None, "the next check lists again");
    assert_eq!(
        pc.files.iter().map(|(_, r)| kind(r)).collect::<Vec<_>>(),
        vec!["changed", "missing"]
    );
    assert!(srv.seen().iter().any(|s| s.path.contains("/contents/")));
    assert_eq!(
        pc.state.get("missing"),
        None,
        "a walk that didn't finish and a 404 prove no absence"
    );
}

/// Q2 (README §2 Bounded; providers.md §3): a walk keeps each file's full path, so it charges
/// every path it keeps to its byte budget: a directory with a long path holding many files that
/// fit every per-answer limit gives no listing once the paths pass the budget, instead of
/// building them all in RAM.
#[tokio::test]
async fn a_walk_charges_the_paths_it_keeps() {
    let (srv, repo) = fake().await;
    let d = Staging::new();
    let opts = srv.client();
    let dir = "d".repeat(1000);
    let n = usize::try_from(MAX_WALK_BYTES).unwrap() / 1000 + 2000;
    let mut files: Vec<(String, String)> = vec![("lists/a.txt".into(), "a.example\n".into())];
    for i in 0..n {
        files.push((format!("{dir}/f{i:06}.txt"), "x\n".into()));
    }
    let refs: Vec<(&str, &str)> = files.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    set(&repo, H1, &refs);
    repo.lock().unwrap().truncated = true;
    let c = ctx(&opts, d.path(), None);
    let pc = Module
        .check(&c, &cfg(), None, &[], &["**/*.txt".into()])
        .await
        .unwrap();
    let trees = srv
        .seen()
        .iter()
        .filter(|s| s.path.contains("/git/trees/"))
        .count();
    assert!(trees <= 4, "the answers fit every limit: {trees} requests");
    assert!(
        pc.listing.is_none(),
        "{} paths kept past the walk's byte budget",
        pc.listing.as_ref().map_or(0, |l| l.files.len())
    );
    assert!(c.take_listing_incomplete().is_some());
}

/// Q2: a path longer than a repository path may be ([`check_path`], which a feed's `file` must
/// pass) is never kept, and the walk doesn't descend where every path would be longer: nested
/// directories with long names don't make it build paths of many KiB.
#[tokio::test]
async fn a_walk_keeps_no_path_longer_than_a_file_path() {
    let (srv, repo) = fake().await;
    let d = Staging::new();
    let opts = srv.client();
    let seg = "s".repeat(250);
    let deep: Vec<String> = (1..=40).map(|k| vec![seg.as_str(); k].join("/")).collect();
    let mut files: Vec<(String, String)> = vec![("lists/a.txt".into(), "a.example\n".into())];
    for p in &deep {
        files.push((format!("{p}/f.txt"), "x\n".into()));
    }
    let refs: Vec<(&str, &str)> = files.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    set(&repo, H1, &refs);
    repo.lock().unwrap().truncated = true;
    let pc = Module
        .check(
            &ctx(&opts, d.path(), None),
            &cfg(),
            None,
            &[],
            &["**/*.txt".into()],
        )
        .await
        .unwrap();
    let l = pc
        .listing
        .expect("the walk of what a file path can reach finishes");
    assert!(l.files.contains(&"lists/a.txt".to_string()));
    let longest = l.files.iter().map(String::len).max().unwrap_or(0);
    assert!(longest <= 1024, "a kept path of {longest} bytes");
    assert!(l.files.iter().all(|f| check_path(f).is_ok()));
    let trees = srv
        .seen()
        .iter()
        .filter(|s| s.path.contains("/git/trees/"))
        .count();
    // The recursive answer, the root, `lists` and the four levels a file path can reach.
    assert!(
        trees <= 3 + 4,
        "{trees} tree requests: no descent past a file path's length"
    );
}

/// A file deleted from the repository is `Missing` (absent from a complete tree).
#[tokio::test]
async fn a_deleted_file_is_missing() {
    let (srv, repo) = fake().await;
    let d = Staging::new();
    let opts = srv.client();
    set(&repo, H1, &[("a.txt", "a\n"), ("b.txt", "b\n")]);
    repo.lock().unwrap().commits = vec![commit(H1, "2026-11-20T10:00:00Z", false)];
    let pc = Module
        .check(
            &ctx(&opts, d.path(), None),
            &cfg(),
            None,
            &[fc("a.txt", None), fc("b.txt", None)],
            &[],
        )
        .await
        .unwrap();
    let (la, lb) = (last_of(&pc.files[0].1, None), last_of(&pc.files[1].1, None));
    let ps = pc.state.clone();
    drop(pc);
    set(&repo, H2, &[("a.txt", "a\n")]);
    let pc = Module
        .check(
            &ctx(&opts, d.path(), Some(Timestamp::now())),
            &cfg(),
            Some(&ps),
            &[fc("a.txt", Some(&la)), fc("b.txt", Some(&lb))],
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        pc.files.iter().map(|(_, r)| kind(r)).collect::<Vec<_>>(),
        vec!["tree", "missing"]
    );
    assert_eq!(pc.listing.unwrap().files, vec!["a.txt".to_string()]);
}

#[tokio::test]
async fn blob_mismatch_and_rate_limits() {
    let (srv, repo) = fake().await;
    let d = Staging::new();
    let opts = srv.client();
    set(&repo, H1, &[("adblock/tif.txt", "||a.example^\n")]);
    repo.lock().unwrap().corrupt = true;
    let pc = Module
        .check(
            &ctx(&opts, d.path(), None),
            &cfg(),
            None,
            &[fc("adblock/tif.txt", None)],
            &[],
        )
        .await
        .unwrap();
    let e = pc.files[0].1.as_ref().unwrap_err();
    assert!(e.to_string().contains("blob hash"), "{e}");
    drop(pc);
    assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0);

    repo.lock().unwrap().rate_limit = Some(Reply::status(429).header("retry-after", "120"));
    match Module
        .check(
            &ctx(&opts, d.path(), None),
            &cfg(),
            None,
            &[fc("adblock/tif.txt", None)],
            &[],
        )
        .await
    {
        Err(CheckError::RateLimited { until }) => {
            let secs = (until - Timestamp::now()).as_secs();
            assert!((100..=121).contains(&secs), "{secs}");
        }
        o => panic!("{o:?}"),
    }
    let reset = (Timestamp::now() + jiff::SignedDuration::from_hours(5)).as_second();
    repo.lock().unwrap().rate_limit = Some(
        Reply::status(403)
            .header("x-ratelimit-remaining", "0")
            .header("x-ratelimit-reset", &reset.to_string()),
    );
    match Module
        .check(&ctx(&opts, d.path(), None), &cfg(), None, &[], &[])
        .await
    {
        Err(CheckError::RateLimited { until }) => {
            // A valid deadline past an hour is kept whole (issue #65), not cut to an hour.
            let want = Timestamp::from_second(reset).unwrap();
            assert_eq!(until, want, "the reset time, 5 h away");
        }
        o => panic!("{o:?}"),
    }
    // A reset beyond the longest cooldown honoured is held to it.
    let far = (Timestamp::now() + jiff::SignedDuration::from_hours(24 * 30)).as_second();
    repo.lock().unwrap().rate_limit = Some(
        Reply::status(403)
            .header("x-ratelimit-remaining", "0")
            .header("x-ratelimit-reset", &far.to_string()),
    );
    match Module
        .check(&ctx(&opts, d.path(), None), &cfg(), None, &[], &[])
        .await
    {
        Err(CheckError::RateLimited { until }) => {
            let max = Timestamp::now() + dates::MAX_COOLDOWN;
            assert!(
                until <= max && until > max - jiff::SignedDuration::from_mins(1),
                "{until}"
            );
        }
        o => panic!("{o:?}"),
    }
    repo.lock().unwrap().rate_limit = Some(Reply::status(403));
    assert!(matches!(
        Module
            .check(&ctx(&opts, d.path(), None), &cfg(), None, &[], &[])
            .await,
        Err(CheckError::Failed(_))
    ));
}

/// A repository that isn't there: `401` without a token, `404` with one that can't see it. A token that
/// GitHub doesn't take is a `401` too. The error names the repository and what to look at.
#[tokio::test]
async fn a_repository_that_is_not_found_is_named() {
    let d = Staging::new();
    let public = json!({"owner": "hagezi", "repo": "dns-blocklists"});
    let error = async |status: u16, host: &'static str, cfg: &serde_json::Value| {
        let srv = TestServer::start(&["github.com", "api.github.com"], move |s: &Seen| {
            match s.host.as_str() {
                "github.com" if host != "github.com" => Reply::ok(LS_REFS_HEAD.replace("{OID}", H1)),
                _ => Reply::status(status),
            }
        })
        .await;
        let ctx = ctx(&srv.client(), d.path(), None);
        Module
            .check(&ctx, cfg, None, &[fc("adblock/tif.txt", None)], &[])
            .await
            .unwrap_err()
            .to_string()
    };
    for (status, host, cfg, want) in [
        (
            401,
            "github.com",
            &public,
            "doesn't exist, was moved or is private",
        ),
        (404, "github.com", &cfg(), "was moved, or the token can't read it"),
        (
            401,
            "github.com",
            &cfg(),
            "refused the token, which is invalid or expired",
        ),
        (403, "github.com", &public, "refused access"),
        (
            404,
            "api.github.com",
            &public,
            "doesn't exist, was moved or is private",
        ),
    ] {
        let e = error(status, host, cfg).await;
        assert!(
            e.contains("hagezi/dns-blocklists") && e.contains(want) && e.contains(&format!("HTTP {status}")),
            "{e}"
        );
    }
    // Any other failure says nothing about the repository.
    let e = error(503, "github.com", &public).await;
    assert_eq!(e, "git ls-refs answered HTTP 503");
}

#[tokio::test]
async fn history_skips_root_commits() {
    let (srv, repo) = fake().await;
    let d = Staging::new();
    let now = Timestamp::now();
    let t = |h: i64| picket_provider_sdk::time::format_secs(&(now - jiff::SignedDuration::from_hours(h)));
    repo.lock().unwrap().commits = vec![
        commit("a", &t(1), false),
        commit("b", &t(7), false),
        commit("c", &t(30), true),
    ];
    let h = Module
        .history(&ctx(&srv.client(), d.path(), None), &cfg(), "adblock/tif.txt")
        .await
        .unwrap();
    assert_eq!(h.len(), 2, "{h:?}");
    let q = srv.seen()[0].query.clone().unwrap();
    assert!(q.contains("path=adblock%2Ftif.txt"), "{q}");
}

/// A full page is followed by the next one, each read once, until a page isn't full.
#[tokio::test]
async fn history_reads_on_past_a_full_page() {
    let (srv, repo) = fake().await;
    let d = Staging::new();
    let now = Timestamp::now();
    let t = |h: i64| picket_provider_sdk::time::format_secs(&(now - jiff::SignedDuration::from_hours(h)));
    let mut commits: Vec<_> = (0..200).map(|i| commit(&format!("r{i}"), &t(1), true)).collect();
    commits[0] = commit("first", &t(1), false);
    commits[100] = commit("second", &t(5), false);
    commits.push(commit("third", &t(9), false));
    repo.lock().unwrap().commits = commits;
    let h = Module
        .history(&ctx(&srv.client(), d.path(), None), &cfg(), "adblock/tif.txt")
        .await
        .unwrap();
    let want = [1, 5, 9].map(|h| ChangeTime::Exact(t(h).parse().unwrap()));
    assert_eq!(h, want);
    assert_eq!(srv.seen().len(), 3);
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
    let m = Module;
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

#[test]
fn api_answers() {
    assert!(
        parse_blob_sha(br#"[{"type": "file"}]"#)
            .unwrap_err()
            .contains("directory")
    );
    assert_eq!(
        parse_blob_sha(br#"{"type": "file", "sha": "ABCDEF0123456789ABCDEF0123456789ABCDEF01"}"#).unwrap(),
        "abcdef0123456789abcdef0123456789abcdef01"
    );
    assert!(parse_blob_sha(b"nope").is_err());
    assert!(parse_commits(b"{}").is_err());
    let c = parse_commits(
        br#"[{"commit": {"committer": {"date": "2026-01-01T00:00:00Z"}}, "parents": []}, {"commit": {}}]"#,
    )
    .unwrap();
    assert_eq!(c.len(), 1);
    assert!(c[0].root);
    let sha = "1111111111111111111111111111111111111111";
    let t = parse_tree(
        format!(
            r#"{{"sha": "x", "truncated": true, "tree": [
                {{"path": "a.txt", "type": "blob", "mode": "100644", "sha": "{sha}"}},
                {{"path": "link", "type": "blob", "mode": "120000", "sha": "{sha}"}},
                {{"path": "sub", "type": "commit", "mode": "160000", "sha": "{sha}"}},
                {{"path": "dir", "type": "tree", "mode": "040000", "sha": "{sha}"}},
                {{"path": "../evil", "type": "blob", "mode": "100644", "sha": "{sha}"}},
                {{"path": "bad", "type": "blob", "mode": "100644", "sha": "zz"}}]}}"#
        )
        .as_bytes(),
    )
    .unwrap();
    assert!(t.truncated);
    let names: Vec<(&str, bool)> = t.entries.iter().map(|e| (e.path.as_str(), e.dir)).collect();
    assert_eq!(
        names,
        vec![("a.txt", false), ("dir", true)],
        "symlinks, submodules and bad entries left out"
    );
    assert!(parse_tree(b"{}").is_err());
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

/// A file a complete tree doesn't hold costs no API request again until the head moves.
#[tokio::test]
async fn a_missing_file_is_asked_for_once_per_head() {
    let (srv, repo) = fake().await;
    let d = Staging::new();
    let opts = srv.client();
    let feeds = [fc("gone.txt", None)];
    let mut state = None;
    let mut check = async || {
        let c = ctx(&opts, d.path(), None);
        srv.clear();
        let pc = Module
            .check(&c, &cfg(), state.as_ref(), &feeds, &[])
            .await
            .unwrap();
        state = Some(pc.state);
        let api = srv.seen().iter().filter(|s| s.host != "github.com").count();
        (kind(&pc.files[0].1), api)
    };
    set(&repo, H1, &[("a.txt", "a\n")]);
    assert_eq!(check().await, ("missing", 1));
    assert_eq!(check().await, ("missing", 0));
    set(&repo, H2, &[("b.txt", "b\n")]);
    assert_eq!(check().await, ("missing", 1));
    set(&repo, H3, &[("gone.txt", "back\n")]);
    assert_eq!(check().await.0, "changed");
}

/// So does a file whose directory is gone, once the walk of a truncated tree finished.
#[tokio::test]
async fn a_finished_walk_proves_a_file_missing() {
    let (srv, repo) = fake().await;
    let d = Staging::new();
    let opts = srv.client();
    let feeds = [fc("lists/old/gone.txt", None)];
    set(&repo, H1, &[("lists/new/a.txt", "a\n")]);
    repo.lock().unwrap().truncated = true;
    let mut state = None;
    for want in [3, 0] {
        srv.clear();
        let c = ctx(&opts, d.path(), None);
        let pc = Module
            .check(&c, &cfg(), state.as_ref(), &feeds, &[])
            .await
            .unwrap();
        assert_eq!(kind(&pc.files[0].1), "missing");
        let api = srv.seen().iter().filter(|s| s.host != "github.com").count();
        assert_eq!(api, want, "the truncated tree, the root and lists");
        state = Some(pc.state);
    }
}

/// A pause that starts while a check runs stops its next request.
#[tokio::test]
async fn a_running_check_sends_nothing_during_a_pause() {
    let (srv, repo) = fake().await;
    let d = Staging::new();
    let opts = srv.client();
    set(&repo, H1, &[("a.txt", "a\n")]);
    let until = Timestamp::now() + jiff::SignedDuration::from_hours(1);
    let seen = Arc::new(srv);
    let sent = seen.clone();
    let c = ctx(&opts, d.path(), None).with_cooldown_gate(CooldownGate {
        held: Arc::new(move || (!sent.seen().is_empty()).then_some(until)),
        pause: Arc::new(|_| {}),
    });
    let out = Module.check(&c, &cfg(), None, &[fc("a.txt", None)], &[]).await;
    assert!(
        matches!(out, Err(CheckError::RateLimited { until: u }) if u == until),
        "{out:?}"
    );
    assert_eq!(seen.seen().len(), 1, "only ls-refs went out");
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

/// A server that never finishes an answer, git's or the API's, doesn't hold up a cancelled check.
#[tokio::test]
async fn a_stalled_answer_ends_when_the_check_is_cancelled() {
    for stalled in [
        "/git-upload-pack",
        "/git/trees/1111111111111111111111111111111111111111",
    ] {
        let repo = Arc::new(Mutex::new(Repo::default()));
        set(&repo, H1, &[("a.txt", "a.example\n")]);
        let answer = handler(repo);
        let srv = TestServer::start(&["github.com", "api.github.com"], move |s| {
            let mut reply = answer(s);
            if s.path.ends_with(stalled) {
                reply.body = ReplyBody::Gated {
                    chunk: Default::default(),
                    release: Default::default(),
                };
            }
            reply
        })
        .await;
        let d = Staging::new();
        let mut ctx = ctx(&srv.client(), d.path(), None);
        cancel_while_reading(&mut ctx, move |resp| resp.url.path().ends_with(stalled));
        let out = Module.check(&ctx, &cfg(), None, &[fc("a.txt", None)], &[]).await;
        assert!(
            matches!(&out, Err(CheckError::Failed(e)) if matches!(e.downcast_ref(), Some(HttpError::Cancelled))),
            "{stalled}: {out:?}"
        );
    }
}
