//! A check against a fake server with git's own objects ([`Git`]).

use std::sync::{Arc, Mutex};

use picket_provider_sdk::download::LastRun;
use picket_provider_sdk::testkit::{
    ManualClock, Reply, ReplyBody, Seen, Staging, TestServer, cancel_while_reading,
};
use serde_json::json;

use super::*;
use crate::testkit::{self, Git, blob_id, plain};
use crate::{OLDER, OtherAccount};

const NOW: &str = "2026-12-31T10:00:00Z";
const ACCOUNT: u64 = 7;

fn at(t: &str) -> Timestamp {
    t.parse().unwrap()
}

/// The server: a repository whose head moves.
struct Fake {
    git: Git,
    head: String,
    account: u64,
    /// The head, the objects and the account from the n-th request on.
    push: Option<(usize, Git, String, u64)>,
    requests: usize,
    /// Given in the place of the n-th answer.
    instead: Option<(usize, Reply)>,
}

impl Fake {
    fn answer(&mut self, s: &Seen) -> Reply {
        self.requests += 1;
        if let Some((_, git, head, account)) = self.push.take_if(|(n, ..)| *n == self.requests) {
            (self.git, self.head, self.account) = (git, head, account);
        }
        if let Some((_, reply)) = self.instead.take_if(|(n, _)| *n == self.requests) {
            return reply;
        }
        Reply::ok(if testkit::asked(&s.body).is_some() {
            self.git.fetch(&s.body)
        } else {
            Git::refs(&self.head, &["main"]).into_bytes()
        })
    }
}

struct Case {
    fake: Arc<Mutex<Fake>>,
    srv: TestServer,
    dir: Staging,
    at: Repository,
}

#[async_trait::async_trait]
impl Host for Case {
    fn repository(&self) -> &Repository {
        &self.at
    }

    async fn account(&self, _: &Ctx) -> Result<u64, CheckError> {
        Ok(self.fake.lock().unwrap().account)
    }
}

type Files<'a> = &'a [(&'a str, &'a str)];

fn seconds(times: &[&str]) -> Vec<i64> {
    times.iter().map(|t| at(t).as_second()).collect()
}

impl Case {
    /// A repository with `files`, each of which changed at every one of `times` (newest first).
    async fn new(files: Files<'_>, times: &[&str]) -> Self {
        let mut git = Git::default();
        let head = git.branch(&plain(files), &seconds(times), false, "");
        let fake = Arc::new(Mutex::new(Fake {
            git,
            head,
            account: ACCOUNT,
            push: None,
            requests: 0,
            instead: None,
        }));
        let of_server = fake.clone();
        let srv = TestServer::start(&["git.example"], move |s| of_server.lock().unwrap().answer(s)).await;
        let remote = Remote {
            url: "https://git.example/o/r.git".parse().unwrap(),
            server: "Example",
            what: "repository o/r".into(),
            login: None,
            refused: "",
        };
        let at = Repository {
            remote,
            branch: Some("main".into()),
            folder: None,
            known: None,
            cooldown: picket_provider_sdk::download::http::cooldown_of,
        };
        Self {
            fake,
            srv,
            dir: Staging::new(),
            at,
        }
    }

    /// A push of `files` on top of the head.
    fn push(&self, files: Files<'_>, time: &str) {
        let mut f = self.fake.lock().unwrap();
        let head = f.head.clone();
        f.head = f.git.commit(&plain(files), &[head], at(time).as_second(), "");
    }

    /// The next answers count from here.
    fn start(&self) -> std::sync::MutexGuard<'_, Fake> {
        let mut f = self.fake.lock().unwrap();
        f.requests = 0;
        f
    }

    fn ctx(&self, last_ok: Option<&str>) -> Ctx {
        self.dir
            .ctx(&self.srv)
            .with_clock(ManualClock::new(at(NOW)))
            .with_now(at(NOW), last_ok.map(at))
    }

    async fn run(
        &self,
        ctx: &Ctx,
        state: &Value,
        feeds: &[(&str, Option<&LastRun>)],
    ) -> Result<ProviderCheck, CheckError> {
        let feeds: Vec<FileCheck> = feeds
            .iter()
            .map(|(file, last)| FileCheck {
                file: (*file).into(),
                last: last.cloned(),
            })
            .collect();
        self.srv.clear();
        check(ctx, self, Some(state), &feeds, &["lists/*".into()]).await
    }

    async fn check(&self, state: &Value, feeds: &[(&str, Option<&LastRun>)]) -> ProviderCheck {
        let ctx = self.ctx(Some("2026-12-31T09:00:00Z"));
        self.run(&ctx, state, feeds).await.unwrap()
    }

    /// The requests since the last check: `refs`, a depth, or `file`.
    fn asked(&self) -> Vec<String> {
        let what = |s: Seen| match testkit::asked(&s.body) {
            None => "refs".to_owned(),
            Some(a) => a.depth.map_or("file".to_owned(), |d| d.to_string()),
        };
        self.srv.seen().into_iter().map(what).collect()
    }
}

/// A run at the head `head`.
fn a_at(head: &str) -> LastRun {
    LastRun {
        updated_at: at("2026-12-29T08:00:00Z"),
        version: blob_id("x"),
        state: json!({"head": head, "blob": blob_id("x")}),
    }
}

fn kind(r: &Result<CheckOutcome, CheckError>) -> String {
    match r {
        Ok(CheckOutcome::Changed { .. }) => "changed".into(),
        Ok(CheckOutcome::Unchanged { method, .. }) => (*method).into(),
        Err(CheckError::Missing) => "missing".into(),
        Err(e) => format!("{e}"),
    }
}

fn kinds(pc: &ProviderCheck) -> Vec<String> {
    pc.files.iter().map(|(_, r)| kind(r)).collect()
}

/// What Core keeps of the n-th file's outcome.
fn kept(pc: &ProviderCheck, n: usize, before: Option<&LastRun>) -> LastRun {
    match &pc.files[n].1 {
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
        Ok(CheckOutcome::Unchanged { state, .. }) => LastRun {
            state: state.clone().unwrap_or_else(|| before.unwrap().state.clone()),
            ..before.unwrap().clone()
        },
        Err(e) => panic!("{e}"),
    }
}

fn text(pc: &ProviderCheck, n: usize) -> String {
    match &pc.files[n].1 {
        Ok(CheckOutcome::Changed { file, .. }) => std::fs::read_to_string(file.path()).unwrap(),
        o => panic!("{o:?}"),
    }
}

fn times(pc: &ProviderCheck, n: usize) -> (Timestamp, Vec<ChangeTime>) {
    match &pc.files[n].1 {
        Ok(CheckOutcome::Changed {
            updated_at,
            change_times,
            ..
        }) => (*updated_at, change_times.clone()),
        o => panic!("{o:?}"),
    }
}

const A: &str = "lists/a.txt";
const B: &str = "lists/b.txt";

/// A push takes the listing, and for each file that changed its times and its content. A head that stays takes one
/// `ls-refs`. A feed that was left out of a check is judged by its own last head.
#[tokio::test]
async fn only_changed_files_are_downloaded() {
    let c = Case::new(
        &[(A, "a1\n"), (B, "b1\n"), ("other/c.txt", "c\n")],
        &["2026-12-30T08:00:00Z"],
    )
    .await;
    let pc = c.check(&Value::Null, &[(A, None), (B, None)]).await;
    assert_eq!(kinds(&pc), ["changed", "changed"]);
    assert_eq!((text(&pc, 0), text(&pc, 1)), ("a1\n".into(), "b1\n".into()));
    assert_eq!(times(&pc, 0), (at("2026-12-30T08:00:00Z"), vec![]));
    let listing = pc.listing.clone().unwrap();
    assert!(listing.whole);
    assert_eq!(
        listing.files,
        [A, B, "other/c.txt"],
        "all of them, whatever is selected"
    );
    assert_eq!(
        c.asked(),
        ["refs", "1", "file", "file", "50"],
        "one for the times of both"
    );
    let (a, b) = (kept(&pc, 0, None), kept(&pc, 1, None));
    assert_eq!(a.version, blob_id("a1\n"));
    let state = pc.state.clone();

    let pc = c.check(&state, &[(A, Some(&a)), (B, Some(&b))]).await;
    assert_eq!(kinds(&pc), ["ls-refs", "ls-refs"]);
    assert!(pc.listing.is_none());
    assert_eq!(c.asked(), ["refs"]);

    c.push(&[(A, "a1\n"), (B, "b2\n")], "2026-12-31T09:30:00Z");
    let pc = c.check(&state, &[(A, Some(&a))]).await;
    assert_eq!(kinds(&pc), ["tree"]);
    assert_eq!(c.asked(), ["refs", "1"]);
    let a = kept(&pc, 0, Some(&a));
    let state = pc.state.clone();

    c.push(&[(A, "a1\n"), (B, "b2\n"), ("x", "x")], "2026-12-31T09:40:00Z");
    let pc = c.check(&state, &[(A, Some(&a)), (B, Some(&b))]).await;
    assert_eq!(kinds(&pc), ["tree", "changed"]);
    assert_eq!(text(&pc, 1), "b2\n");
    let changed = at("2026-12-31T09:30:00Z");
    assert_eq!(times(&pc, 1), (changed, vec![ChangeTime::Exact(changed)]));
}

/// Commits without a change of the file are read past, as many as it takes, up to a number. Then the change was before
/// the oldest of them, and since the last check.
#[tokio::test]
async fn times_behind_many_commits() {
    let c = Case::new(&[(A, "a1\n")], &["2026-12-29T08:00:00Z"]).await;
    let first = kept(&c.check(&Value::Null, &[(A, None)]).await, 0, None);
    c.push(&[(A, "a2\n")], "2026-12-31T09:10:00Z");
    for n in 0..60 {
        c.push(&[(A, "a2\n"), ("n", &n.to_string())], "2026-12-31T09:20:00Z");
    }
    let pc = c.check(&Value::Null, &[(A, Some(&first))]).await;
    let changed = at("2026-12-31T09:10:00Z");
    assert_eq!(times(&pc, 0), (changed, vec![ChangeTime::Exact(changed)]));
    assert_eq!(c.asked(), ["refs", "1", "file", "50", "1000"]);

    for n in 0..1000 {
        c.push(&[(A, "a2\n"), ("m", &n.to_string())], "2026-12-31T09:30:00Z");
    }
    let pc = c.check(&Value::Null, &[(A, Some(&first))]).await;
    let since = ChangeTime::Interval {
        lo: at("2026-12-31T09:00:00Z"),
        hi: at(NOW),
    };
    assert_eq!(times(&pc, 0), (at("2026-12-31T09:30:00Z"), vec![since]));
    assert_eq!(text(&pc, 0), "a2\n");
}

/// A list comes without its times, if those can't be read, and a limit met there takes nothing from it.
#[tokio::test]
async fn a_list_doesnt_wait_for_its_times() {
    for status in [500, 429] {
        let c = Case::new(&[(A, "a1\n")], &["2026-12-29T08:00:00Z"]).await;
        c.start().instead = Some((4, Reply::status(status).header("retry-after", "60")));
        let pc = c.check(&Value::Null, &[(A, None)]).await;
        assert_eq!(text(&pc, 0), "a1\n");
        assert_eq!(c.asked(), ["refs", "1", "file", "50"]);
        assert_eq!(times(&pc, 0).0, at("2026-12-29T08:00:00Z"), "the head's");
    }
}

/// A branch that is one commit, rewritten at each push: its time is that of every file.
#[tokio::test]
async fn a_branch_that_is_one_commit() {
    let c = Case::new(&[(A, "a1\n")], &["2026-12-29T08:00:00Z"]).await;
    let first = kept(&c.check(&Value::Null, &[(A, None)]).await, 0, None);
    {
        let mut f = c.start();
        f.git = Git::default();
        f.head = f.git.commit(
            &plain(&[(A, "a2\n")]),
            &[],
            at("2026-12-31T09:15:00Z").as_second(),
            "",
        );
    }
    let pc = c.check(&Value::Null, &[(A, Some(&first))]).await;
    let changed = at("2026-12-31T09:15:00Z");
    assert_eq!(times(&pc, 0), (changed, vec![ChangeTime::Exact(changed)]));
    assert_eq!(c.asked(), ["refs", "1", "file"]);
    let none = history(&c.ctx(None), &c, A).await.unwrap();
    assert!(none.is_empty(), "nothing is known of what was before: {none:?}");
}

/// A branch that goes back to an old build has that build's date, not the check's. The schedule learns only that it changed
/// since the last check.
#[tokio::test]
async fn a_branch_that_goes_back() {
    let c = Case::new(&[(A, "new\n")], &["2026-12-31T08:00:00Z"]).await;
    let last = kept(&c.check(&Value::Null, &[(A, None)]).await, 0, None);
    let old = at("2026-12-20T08:00:00Z");
    // One commit, or the newest of several.
    for first in [true, false] {
        {
            let mut f = c.start();
            f.git = Git::default();
            f.head = f
                .git
                .branch(&plain(&[(A, "old\n")]), &[old.as_second()], first, "");
        }
        let pc = c.check(&Value::Null, &[(A, Some(&last))]).await;
        let since = ChangeTime::Interval {
            lo: at("2026-12-31T09:00:00Z"),
            hi: at(NOW),
        };
        assert_eq!(times(&pc, 0), (old, vec![since]), "one commit: {first}");
        assert_eq!(c.asked(), ["refs", "1", "file"]);
    }
    // Also if a push that leaves the list alone came after that.
    c.push(&[(A, "old\n"), ("x", "x")], "2026-12-31T09:30:00Z");
    let pc = c.check(&Value::Null, &[(A, Some(&last))]).await;
    assert_eq!(times(&pc, 0).0, old);
    assert_eq!(c.asked(), ["refs", "1", "file", "50"]);
}

/// A file that a whole listing doesn't have is missing, and isn't asked for again until the head moves.
#[tokio::test]
async fn a_missing_file() {
    let c = Case::new(&[(A, "a1\n")], &["2026-12-29T08:00:00Z"]).await;
    let pc = c.check(&Value::Null, &[(A, None), (B, None)]).await;
    assert_eq!(kinds(&pc), ["changed", "missing"]);
    let a = kept(&pc, 0, None);
    let pc = c.check(&pc.state, &[(A, Some(&a)), (B, None)]).await;
    assert_eq!(kinds(&pc), ["ls-refs", "missing"]);
    assert_eq!(c.asked(), ["refs"]);
    c.push(&[(A, "a1\n"), (B, "b\n")], "2026-12-31T09:30:00Z");
    let pc = c.check(&pc.state, &[(A, Some(&a)), (B, None)]).await;
    assert_eq!(kinds(&pc), ["tree", "changed"]);
}

/// A push can leave the head unknown to the server at any request. The check then starts over, once.
#[tokio::test]
async fn a_push_during_a_check() {
    for n in 2..=4 {
        let c = Case::new(&[(A, "a1\n")], &["2026-12-29T08:00:00Z"]).await;
        let mut git = Git::default();
        let head = git.commit(&plain(&[(A, "a2\n")]), &[], at(NOW).as_second(), "");
        c.start().push = Some((n, git, head.clone(), ACCOUNT));
        let pc = c.check(&Value::Null, &[(A, None)]).await;
        assert_eq!(text(&pc, 0), "a2\n", "{n}");
        assert_eq!(pc.state["listed_head"], head);
    }
    // An object that is gone while the head stays is an error, and no missing file.
    let c = Case::new(&[(A, "a1\n")], &["2026-12-29T08:00:00Z"]).await;
    let gone = testkit::pkt("ERR upload-pack: not our ref 1\n");
    c.start().instead = Some((3, Reply::ok(gone)));
    let pc = c.check(&Value::Null, &[(A, None)]).await;
    assert!(kinds(&pc)[0].contains("not our ref"), "{:?}", kinds(&pc));
}

/// Nothing is taken from a repository that belongs to another account, nor from one that did when git was asked:
/// what came from there isn't in the account's.
#[tokio::test]
async fn a_repository_of_another_account() {
    let known = Known {
        account: ACCOUNT,
        no_older: false,
    };
    let mut c = Case::new(&[(A, "a1\n")], &["2026-12-29T08:00:00Z"]).await;
    c.at.known = Some(known);
    c.start().account = 1;
    let ctx = c.ctx(None);
    let Err(CheckError::Failed(e)) = c.run(&ctx, &Value::Null, &[(A, None)]).await else {
        panic!("another account's list was taken");
    };
    assert!(e.is::<OtherAccount>(), "{e}");
    assert_eq!(c.asked(), ["refs", "1"]);

    // Also if it has a copy, whose head is the one that a list was last taken at, and another one is still to be read.
    c.start().account = ACCOUNT;
    let pc = c.check(&Value::Null, &[(A, None)]).await;
    let a = kept(&pc, 0, None);
    c.start().account = 1;
    let Err(CheckError::Failed(e)) = c
        .run(&ctx, &pc.state, &[(A, Some(&a)), (B, Some(&a_at("1")))])
        .await
    else {
        panic!("another account's list was taken");
    };
    assert!(e.is::<OtherAccount>(), "{e}");
    let e = history(&ctx, &c, A).await.unwrap_err();
    assert!(
        e.downcast_ref::<CheckError>()
            .unwrap()
            .to_string()
            .contains("belongs to account 1"),
        "{e}"
    );

    let mut c = Case::new(&[(A, "the stranger's\n")], &["2026-12-29T08:00:00Z"]).await;
    c.at.known = Some(known);
    let mut git = Git::default();
    let head = git.commit(&plain(&[(A, "a1\n")]), &[], at(NOW).as_second(), "");
    c.start().push = Some((3, git, head, ACCOUNT));
    let pc = c.check(&Value::Null, &[(A, None)]).await;
    assert_eq!(text(&pc, 0), "a1\n", "the account's own, from the start");
}

/// Of a preset's two sources, the one not in use is left alone with other content, unless that is known to be newer.
#[tokio::test]
async fn older_content_is_left_alone() {
    let mut c = Case::new(&[(A, "a1\n")], &["2026-12-31T08:12:29Z"]).await;
    c.at.known = Some(Known {
        account: ACCOUNT,
        no_older: true,
    });
    let last = |body: &str, t: &str| LastRun {
        updated_at: at(t),
        version: blob_id(body),
        state: Value::Null,
    };
    let mut same = last("a1\n", "2026-12-31T08:16:50Z");
    let pc = c.check(&Value::Null, &[(A, Some(&same))]).await;
    assert_eq!(kinds(&pc), ["changed"], "Core may have no state of this source");
    assert_eq!(times(&pc, 0).0, at("2026-12-31T08:12:29Z"));
    same.state = kept(&pc, 0, None).state;
    c.push(&[(A, "a1\n"), ("x", "x")], "2026-12-31T08:12:29Z");
    let newer = last("a2\n", "2026-12-31T08:16:50Z");
    let pc = c.check(&Value::Null, &[(A, Some(&same))]).await;
    assert_eq!(kinds(&pc), ["tree"]);
    let pc = c.check(&Value::Null, &[(A, Some(&newer))]).await;
    assert_eq!(kinds(&pc), [OLDER]);
    let older = last("a0\n", "2026-12-31T08:00:00Z");
    let pc = c.check(&Value::Null, &[(A, Some(&older))]).await;
    assert_eq!(kinds(&pc), ["changed"]);
    // Whether it is older isn't known: that is no list, and no success either.
    c.start().instead = Some((3, Reply::status(500)));
    let pc = c.check(&Value::Null, &[(A, Some(&older))]).await;
    assert!(
        kinds(&pc)[0].contains("can't be read from the repository's commits"),
        "{:?}",
        kinds(&pc)
    );
    assert!(!c.asked().contains(&"file".to_owned()));
    // But if the commits that were read end before the last content, it is.
    for n in 0..1001 {
        c.push(&[(A, "a1\n"), ("n", &n.to_string())], "2026-12-31T08:16:00Z");
    }
    let pc = c.check(&Value::Null, &[(A, Some(&newer))]).await;
    assert_eq!(kinds(&pc), [OLDER]);
}

/// An answer over a limit gives no listing, and no file is missing for it. It isn't asked for again at that head.
#[tokio::test]
async fn a_repository_over_a_limit() {
    let c = Case::new(&[(A, "a1\n")], &["2026-12-29T08:00:00Z"]).await;
    let a = kept(&c.check(&Value::Null, &[(A, None)]).await, 0, None);
    c.push(&[(A, "a2\n")], "2026-12-31T09:30:00Z");
    c.start().git.too_large = true;
    let mut state = Value::Null;
    // Read again after six hours, however often it was checked meanwhile.
    for (hour, asked) in [
        (0, &["refs", "1"][..]),
        (1, &["refs"]),
        (5, &["refs"]),
        (6, &["refs", "1"]),
    ] {
        let now = at(NOW) + SignedDuration::from_hours(hour);
        let ctx = c.ctx(None).with_now(now, Some(now));
        let pc = c.run(&ctx, &state, &[(A, Some(&a)), (B, None)]).await.unwrap();
        assert!(pc.listing.is_none());
        assert!(ctx.take_listing_incomplete().is_some());
        assert!(
            kinds(&pc).iter().all(|k| k.contains("more than")),
            "{:?}",
            kinds(&pc)
        );
        assert_eq!(c.asked(), asked, "after {hour} hours");
        state = pc.state;
    }
    c.push(&[(A, "a3\n")], "2026-12-31T09:40:00Z");
    c.start().git.too_large = false;
    let pc = c.check(&state, &[(A, Some(&a))]).await;
    assert_eq!(text(&pc, 0), "a3\n");
    assert!(pc.state.get("walk_failed").is_none());
}

/// With too many files for a listing, it has those that a pattern or a feed's path can reach. If those are too many as
/// well, the files that are named in full are found all the same.
#[tokio::test]
async fn a_listing_of_what_can_be_reached() {
    let c = Case::new(&[], &["2026-12-29T08:00:00Z"]).await;
    c.start().git.bloated = true;
    c.push(
        &[(A, "a\n"), ("d/x/y.txt", "y\n"), ("z.txt", "z\n")],
        "2026-12-31T09:30:00Z",
    );
    let feeds = [("d/x/y.txt", None), (B, None)];
    let pc = c.check(&Value::Null, &feeds).await;
    assert_eq!(kinds(&pc), ["changed", "missing"]);
    let listing = pc.listing.unwrap();
    assert!(!listing.whole && !listing.adds);
    assert_eq!(listing.files, ["d/x/y.txt", A, "z.txt"]);

    let ctx = c.ctx(None);
    let feeds: Vec<FileCheck> = ["d/x/y.txt", B]
        .map(|file| FileCheck {
            file: file.into(),
            last: None,
        })
        .into();
    let select = ["**/*.txt".into(), "z.txt".into(), "gone.txt".into()];
    let pc = check(&ctx, &c, None, &feeds, &select).await.unwrap();
    assert_eq!(kinds(&pc), ["changed", "missing"]);
    let listing = pc.listing.unwrap();
    assert!(!listing.whole && listing.adds);
    assert_eq!(listing.files, ["d/x/y.txt", "z.txt"]);
    assert!(ctx.take_listing_incomplete().unwrap().contains("named in full"));
    // Without any of them there is no listing: where Core has none yet, an empty one would say that there are no files.
    let pc = check(&ctx, &c, None, &[], &["**/*.none".into(), "gone.txt".into()])
        .await
        .unwrap();
    assert!(pc.listing.is_none());
    // A file that couldn't be read then is asked for at the next check, and nothing else is.
    c.start().instead = Some((3, Reply::status(500)));
    let pc = check(&ctx, &c, None, &feeds, &select).await.unwrap();
    assert!(kinds(&pc)[0].contains("HTTP 500"), "{:?}", kinds(&pc));
    let pc = check(&ctx, &c, Some(&pc.state), &feeds, &select).await.unwrap();
    assert_eq!(kinds(&pc), ["changed", "missing"]);
    assert!(pc.listing.is_none());
}

/// A limit met at one file holds back the next ones, and not what came before.
#[tokio::test]
async fn a_rate_limit_and_a_file_over_the_limit() {
    let big = "x".repeat(300);
    let c = Case::new(
        &[(A, &big), (B, "b1\n"), ("c", "c1\n")],
        &["2026-12-29T08:00:00Z"],
    )
    .await;
    let limited = Reply::status(429).header("retry-after", "600");
    c.start().instead = Some((4, limited));
    let mut ctx = c.ctx(None);
    ctx.max_download = 200;
    let pc = c
        .run(&ctx, &Value::Null, &[(A, None), (B, None), ("c", None)])
        .await
        .unwrap();
    assert!(
        matches!(
            &pc.files[0].1,
            Err(CheckError::OverDownloadLimit(OverDownloadLimit(200)))
        ),
        "{:?}",
        kinds(&pc)
    );
    for (_, r) in &pc.files[1..] {
        assert!(matches!(r, Err(CheckError::RateLimited { .. })), "{r:?}");
    }
    assert_eq!(c.asked(), ["refs", "1", "file", "file"]);
}

/// Each says what is wrong, and that the file is missing in none of them.
#[tokio::test]
async fn answers_that_are_no_repository() {
    let mut c = Case::new(&[(A, "a1\n")], &["2026-12-29T08:00:00Z"]).await;
    let failure = async |c: &Case| {
        let ctx = c.ctx(None);
        let e = c.run(&ctx, &Value::Null, &[(A, None)]).await.unwrap_err();
        assert!(matches!(e, CheckError::Failed(_)), "{e:?}");
        e.to_string()
    };
    let page = Reply::ok("<html></html>").header("content-type", "text/html");
    c.start().instead = Some((2, page));
    assert!(failure(&c).await.contains("repository o/r: a web page"));
    c.start().git.no_filter = true;
    assert!(failure(&c).await.contains("partial clone"));
    c.start().git.no_filter = false;
    c.start().git.cut_short = true;
    assert_eq!(
        failure(&c).await,
        "repository o/r: git's answer can't be read: it is cut short"
    );
    c.start().git.cut_short = false;
    c.at.folder = Some("lists/none".into());
    assert_eq!(failure(&c).await, "repository o/r has no folder \"lists/none\"");
    let head = std::mem::replace(&mut c.start().head, "1".repeat(64));
    assert!(failure(&c).await.contains("SHA-256"));
    c.start().head = head;
    c.at.branch = Some("gone".into());
    assert!(failure(&c).await.contains("no refs/heads/gone"));
}

/// The history goes back 60 days or 20 changes. One that is cut off before that is none.
#[tokio::test]
async fn the_history_of_a_new_list() {
    let dates: Vec<String> = (1..=25)
        .rev()
        .map(|d| format!("2026-12-{d:02}T08:00:00Z"))
        .collect();
    let dates: Vec<&str> = dates.iter().map(String::as_str).collect();
    let exact =
        |dates: &[&str]| -> Vec<ChangeTime> { dates.iter().map(|d| ChangeTime::Exact(at(d))).collect() };
    let c = Case::new(&[(A, "a\n")], &dates).await;
    let found = history(&c.ctx(None), &c, A).await.unwrap();
    assert_eq!(found, exact(&dates[..20]));
    let c = Case::new(
        &[(A, "a\n")],
        &[
            "2026-12-20T08:00:00Z",
            "2026-12-10T08:00:00Z",
            "2026-10-01T08:00:00Z",
        ],
    )
    .await;
    let found = history(&c.ctx(None), &c, A).await.unwrap();
    assert_eq!(found, exact(&["2026-12-20T08:00:00Z", "2026-12-10T08:00:00Z"]));
    assert_eq!(c.asked(), ["refs", "50"]);
    assert!(history(&c.ctx(None), &c, "../a").await.is_err());

    // Core asks again after what it takes for a limit, and not after another error.
    let page = Reply::ok("nonsense");
    for (reply, again) in [
        (Reply::status(429), true),
        (Reply::status(500), true),
        (page, false),
    ] {
        c.start().instead = Some((2, reply));
        let e = history(&c.ctx(None), &c, A).await.unwrap_err();
        let e: CheckError = e.downcast().unwrap();
        assert_eq!(matches!(e, CheckError::RateLimited { .. }), again, "{e}");
    }
}

/// A server that never ends an answer doesn't hold up a cancelled check.
#[tokio::test]
async fn a_stalled_answer_ends_when_the_check_is_cancelled() {
    for n in [1, 2, 3] {
        let c = Case::new(&[(A, "a1\n")], &["2026-12-29T08:00:00Z"]).await;
        let mut stalled = Reply::ok("");
        stalled.body = ReplyBody::Gated {
            chunk: Default::default(),
            release: Default::default(),
        };
        c.start().instead = Some((n, stalled));
        let mut ctx = c.ctx(None);
        let answers = std::sync::atomic::AtomicUsize::new(0);
        cancel_while_reading(&mut ctx, move |_| {
            answers.fetch_add(1, Ordering::Relaxed) + 1 == n
        });
        let out = c.run(&ctx, &json!(null), &[(A, None)]).await;
        let e = match &out {
            Ok(pc) => pc.files[0].1.as_ref().unwrap_err(),
            Err(e) => e,
        };
        assert!(e.to_string().contains("cancelled"), "{n}: {e}");
    }
}

/// A file's path is relative, stays in the repository, and isn't longer than a listing keeps.
#[test]
fn paths_in_a_repository() {
    for (path, ok) in [
        ("a", true),
        ("a b/.c/d..e", true),
        ("", false),
        ("/a", false),
        ("a/", false),
        ("a//b", false),
        ("./a", false),
        ("a/../b", false),
        ("..", false),
        ("a\nb", false),
    ] {
        assert_eq!(check_path(path).is_ok(), ok, "{path:?}");
    }
    assert!(check_path(&"x".repeat(crate::MAX_PATH)).is_ok());
    assert!(check_path(&"x".repeat(crate::MAX_PATH + 1)).is_err());
}
