//! The sources of a preset's lists: read only while they belong to the preset's account, and the backup only
//! while the first one can't be read.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use common::Core;
use common::feeds::{check_provider, config_seen, open_entry_keys, ui, wait_until};
use common::github::{self, Repo};
use common::gitlab::{self, GitLab};
use picket_core::alerts::{Alert, AlertState};
use picket_core::clock::{ManualTime, far_away_schedule};
use picket_core::run::StartOptions;
use picket_provider_sdk::testkit::{Reply, ReplyBody, Seen, TestServer};
use reqwest::Method;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::common;

const TIF: &str = "hagezi-adblock-tif";

/// HaGeZi's two places: the preset's provider reads the first.
struct Places {
    gitlab: Arc<Mutex<GitLab>>,
    github: Arc<Mutex<Repo>>,
    srv: TestServer,
    time: ManualTime,
    /// The first place accepts requests and never ends an answer.
    hangs: Arc<AtomicBool>,
    /// How long Core waits for more of an answer.
    idle: Duration,
}

impl Places {
    async fn new() -> Self {
        let gitlab = Arc::new(Mutex::new(GitLab::new("hagezi/mirror", &[])));
        let github = Arc::new(Mutex::new(Repo::default()));
        let hosts: Vec<&str> = [&["gitlab.com"], github::HOSTS].concat();
        let (lab, hub) = (gitlab::handler(&gitlab), github.clone());
        let hangs = Arc::new(AtomicBool::new(false));
        let hang = hangs.clone();
        let srv = TestServer::start(&hosts, move |s: &Seen| match s.host.as_str() {
            "gitlab.com" if hang.load(Ordering::SeqCst) => {
                let mut reply = Reply::ok("");
                reply.body = ReplyBody::Gated {
                    chunk: bytes::Bytes::from_static(b"0"),
                    release: CancellationToken::new(),
                };
                reply
            }
            "gitlab.com" => lab(s),
            _ => github::handle(&hub.lock().unwrap(), s),
        })
        .await;
        let time = ManualTime::new();
        let places = Self {
            gitlab,
            github,
            srv,
            time,
            hangs,
            idle: Duration::from_secs(30),
        };
        places.push(1, "one.example");
        places
    }

    fn gitlab(&self) -> MutexGuard<'_, GitLab> {
        self.gitlab.lock().unwrap()
    }

    fn github(&self) -> MutexGuard<'_, Repo> {
        self.github.lock().unwrap()
    }

    /// Build `n`, in which the first list blocks `name`, in the first place.
    fn push(&self, n: u32, name: &str) {
        let (tif, ultimate) = (format!("||{name}^\n"), "||ultimate.example^\n");
        let files = [
            ("dns-blocklists/adblock/tif.txt", tif.as_str()),
            ("dns-blocklists/adblock/ultimate.txt", ultimate),
        ];
        let mut g = self.gitlab();
        g.commit(n, &files);
        g.commits = vec![(self.time.now().to_string(), true)];
    }

    /// The same in the backup, `minutes` before now. Its commits have ids of their own.
    fn push_backup(&self, n: u32, name: &str, minutes: i64) {
        let at = self.time.now() - jiff::SignedDuration::from_mins(minutes);
        let (tif, ultimate) = (format!("||{name}^\n"), "||ultimate.example^\n");
        let files = [
            ("adblock/tif.txt", tif.as_str()),
            ("adblock/ultimate.txt", ultimate),
        ];
        let mut g = self.github();
        g.set(100 + n, &files);
        g.commits = vec![github::commit(&at.to_string(), true)];
    }

    /// What was asked of a host since the last call.
    fn asked(&self, host: &str) -> usize {
        let n = self.srv.seen().iter().filter(|s| s.host.ends_with(host)).count();
        self.srv.clear();
        n
    }

    /// The lists downloaded from the backup since the last call.
    fn downloads(&self) -> usize {
        let n = self.github().downloads(&self.srv.seen()).len();
        self.srv.clear();
        n
    }

    fn options(&self) -> StartOptions {
        let mut feed_http = picket_download::testkit::http_options(&self.srv);
        feed_http.idle_timeout = self.idle;
        StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            feed_http,
            time: Some(self.time.clone()),
            ..Default::default()
        }
    }

    /// A core with the preset, whose provider has checked once and is checked by hand from now on.
    async fn core(&self) -> Core {
        let patch = json!({"web": {"tls": "off", "session_idle": "1d", "session_lifetime": "30d"}});
        let c = common::start_core_with(Some(patch), self.options()).await;
        send(&c, Method::POST, "/feed-presets/hagezi", &json!({})).await;
        idle(&c).await;
        let trigger = json!({"kind": "cron", "cron": far_away_schedule()});
        edit(&c, "trigger", trigger).await;
        idle(&c).await;
        assert_eq!(blocks(&c), "one.example");
        c
    }
}

async fn send(c: &Core, method: Method, path: &str, body: &Value) -> Value {
    let r = ui(c, method, path).json(body).send().await.unwrap();
    let (status, text) = (r.status(), r.text().await.unwrap());
    assert!(status.is_success(), "{path}: {status} {text}");
    serde_json::from_str(&text).unwrap_or(Value::Null)
}

/// Sets one field of what the provider stores, and waits until its checks know of it.
async fn edit(c: &Core, field: &str, value: Value) {
    let view = send(c, Method::GET, "/feed-providers/hagezi/resolved", &Value::Null).await;
    let mut body = view["stored"].clone();
    body[field] = value;
    send(c, Method::PUT, "/feed-providers/hagezi", &body).await;
    config_seen(c).await;
}

/// Waits until the provider has both feeds and nothing of it is under way.
async fn idle(c: &Core) {
    wait_until("the provider to be done", || async {
        let feeds = c.state.feeds.provider_feeds("hagezi");
        feeds.len() == 2
            && !c.state.feeds.is_checking("hagezi")
            && feeds
                .iter()
                .all(|f| !c.state.feeds.is_busy(&f.id) && !open_entry_keys(c, &f.id).is_empty())
    })
    .await;
}

/// The name that the first list blocks.
fn blocks(c: &Core) -> String {
    let keys = open_entry_keys(c, TIF);
    let [key] = keys.as_slice() else {
        panic!("{keys:?}")
    };
    let labels: Vec<&str> = key.trim_start_matches("dns:").rsplit('.').collect();
    labels.join(".")
}

async fn number(c: &Core, sql: &'static str) -> i64 {
    let read = move |db: &rusqlite::Connection| Ok::<_, anyhow::Error>(db.query_row(sql, [], |r| r.get(0))?);
    c.state.db.read(read).await.unwrap()
}

/// Moves the clock on and has the provider checked. Its own retry may be first.
async fn check_after(c: &Core, time: &ManualTime, hours: u64) {
    const CHECKS: &str = "SELECT count(*) FROM feed_provider_checks WHERE provider_id = 'hagezi'";
    idle(c).await;
    let before = number(c, CHECKS).await;
    time.advance(Duration::from_secs(hours * 3600));
    check_provider(c, "hagezi").await;
    wait_until("the check", || async { number(c, CHECKS).await > before }).await;
    idle(c).await;
}

/// Starts a core on a copy of `c`'s data directory, changed by `sql`.
async fn restarted(c: Core, places: &Places, sql: &str) -> Core {
    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    let db = rusqlite::Connection::open(dir.path().join("core.db")).unwrap();
    db.execute_batch(sql).unwrap();
    drop(db);
    common::start_core_in(dir, init, places.options()).await
}

async fn alert(c: &Core, key: &str) -> Option<Alert> {
    c.state.alerts.get_by_key(key).await.unwrap()
}

async fn other_account(c: &Core) -> Option<Alert> {
    alert(c, "feed_provider_other_account:hagezi").await
}

/// A provider with lists in place from before there was a check of the account, also once restored, takes no
/// list of whoever has the name now. Its lists stay, and the next one of the account is taken. One alert lasts as
/// long.
#[tokio::test(flavor = "multi_thread")]
async fn a_strangers_list_is_never_taken() {
    let places = Places::new().await;
    let c = places.core().await;
    let refused = async |c: &Core| {
        assert_eq!(blocks(c), "one.example");
        let alert = other_account(c).await.unwrap();
        assert_eq!((alert.state, alert.count), (AlertState::Open, 1));
        let error = alert.details["last_error"].as_str().unwrap();
        assert!(
            error.contains("hagezi/mirror belongs to account 1 now"),
            "{error}"
        );
    };

    // The stranger begins with a copy. Of its two files, one is still to be read.
    places.gitlab().account = 1;
    let forget = format!("UPDATE feed_state SET last_json = NULL WHERE feed_id = '{TIF}'");
    let c = restarted(c, &places, &forget).await;
    check_after(&c, &places.time, 1).await;
    refused(&c).await;
    places.push(2, "stranger.example");
    check_after(&c, &places.time, 1).await;
    refused(&c).await;

    // As an edit of the source does, or a source that is checked in full again.
    let forget = "UPDATE feed_state SET last_json = NULL; UPDATE feed_provider_state SET state_json = NULL;";
    let c = restarted(c, &places, forget).await;
    check_after(&c, &places.time, 1).await;
    refused(&c).await;
    // A check that fails for another reason says nothing of whose it is.
    places.gitlab().down = true;
    check_after(&c, &places.time, 1).await;
    places.gitlab().down = false;
    assert_eq!(other_account(&c).await.unwrap().state, AlertState::Open);

    places.gitlab().account = gitlab::ACCOUNT;
    places.push(3, "three.example");
    check_after(&c, &places.time, 1).await;
    assert_eq!(blocks(&c), "three.example");
    assert_eq!(other_account(&c).await.unwrap().state, AlertState::Resolved);

    // The copy's head is the one that was read last, and a source of one's own is no stranger's.
    places.gitlab().account = 1;
    places.push(4, "stranger.example");
    check_after(&c, &places.time, 1).await;
    places.gitlab().head = gitlab::head(3);
    check_after(&c, &places.time, 1).await;
    assert_eq!(other_account(&c).await.unwrap().state, AlertState::Open);
    edit(&c, "config", json!({"project": "mine/lists"})).await;
    check_after(&c, &places.time, 1).await;
    assert_eq!(other_account(&c).await.unwrap().state, AlertState::Resolved);
}

/// Since when the provider reads the backup.
async fn backup_since(c: &Core) -> Option<String> {
    let sql = "SELECT backup_since FROM feed_provider_state WHERE provider_id = 'hagezi'";
    let read = move |db: &rusqlite::Connection| Ok::<_, anyhow::Error>(db.query_row(sql, [], |r| r.get(0))?);
    c.state.db.read(read).await.unwrap()
}

/// What an edit of the source would start over.
async fn kept(c: &Core) -> (String, String) {
    let sql = "SELECT group_concat(f.source_gen || f.epoch_at), p.source_gen || p.list_gen
               FROM feed_state f, feed_provider_state p WHERE p.provider_id = 'hagezi'";
    let read = move |db: &rusqlite::Connection| {
        Ok::<_, anyhow::Error>(db.query_row(sql, [], |r| Ok((r.get(0)?, r.get(1)?)))?)
    };
    c.state.db.read(read).await.unwrap()
}

/// Whether the provider's alert of this kind is open; after a colon, which one.
async fn open(c: &Core, kind: &str) -> bool {
    let (kind, which) = kind.split_once(':').unwrap_or((kind, ""));
    let key = format!("{kind}:hagezi:{which}");
    let alert = alert(c, key.trim_end_matches(':')).await;
    alert.is_some_and(|a| a.state == AlertState::Open)
}

/// A first source that can't be read for a day gives way to the backup. That has the same build under a commit
/// a few minutes older, which is no change. The feeds stay what they are, also over a restart. The first source
/// is asked every six hours, and taken again once it works.
#[tokio::test(flavor = "multi_thread")]
async fn a_source_that_fails_for_a_day() {
    let places = Places::new().await;
    let (time, c) = (&places.time, places.core().await);
    places.push_backup(1, "one.example", 4);
    let before = kept(&c).await;
    places.gitlab().down = true;
    places.srv.clear();
    // The first one begins the day.
    for _ in 0..5 {
        check_after(&c, time, 5).await;
    }
    assert_eq!((places.asked("github.com"), backup_since(&c).await), (0, None));
    assert!(open(&c, "feed_provider_down").await);

    check_after(&c, time, 5).await;
    let since = backup_since(&c).await;
    assert!(since.is_some());
    assert_eq!(blocks(&c), "one.example");
    assert_eq!(places.downloads(), 0, "the same lists");
    assert!(!open(&c, "feed_provider_down").await);
    let status = send(&c, Method::GET, "/feed-providers/hagezi/status", &Value::Null).await;
    let backup = &status["backup"];
    assert_eq!(backup["location"], "https://github.com/hagezi/dns-blocklists/");
    assert!(
        backup["first_error"].as_str().unwrap().contains("HTTP 503"),
        "{backup}"
    );
    // One that somebody resolves stays so while the first source goes on failing.
    let id = alert(&c, "feed_provider_on_backup:hagezi").await.unwrap().id;
    send(&c, Method::POST, &format!("/alerts/{id}/resolve"), &json!({})).await;

    places.push_backup(2, "two.example", 0);
    check_after(&c, time, 1).await;
    assert_eq!(blocks(&c), "two.example");
    assert_eq!(
        (backup_since(&c).await, kept(&c).await),
        (since.clone(), before.clone())
    );

    let c = restarted(c, &places, "").await;
    // It works again, and is a build behind.
    places.gitlab().down = false;
    check_after(&c, time, 7).await;
    assert_eq!(
        (backup_since(&c).await, blocks(&c)),
        (since, "two.example".into())
    );
    assert!(!open(&c, "feed_provider_on_backup").await);
    places.push(3, "three.example");
    check_after(&c, time, 7).await;
    assert_eq!(
        (backup_since(&c).await, blocks(&c)),
        (None, "three.example".into())
    );
    assert!(!open(&c, "feed_provider_on_backup").await);
    let status = send(&c, Method::GET, "/feed-providers/hagezi/status", &Value::Null).await;
    assert!(status.get("backup").is_none(), "{status}");
    assert_eq!(kept(&c).await, before);
    places.srv.clear();
    check_after(&c, time, 7).await;
    assert_eq!(places.asked("github.com"), 0);
}

/// A first source that accepts requests and never ends an answer is one that fails.
#[tokio::test(flavor = "multi_thread")]
async fn a_source_that_never_answers() {
    let mut places = Places::new().await;
    places.idle = Duration::from_secs(2);
    let (time, c) = (&places.time, places.core().await);
    places.push_backup(2, "two.example", -1);
    places.hangs.store(true, Ordering::SeqCst);
    for _ in 0..4 {
        assert_eq!(blocks(&c), "one.example");
        check_after(&c, time, 9).await;
    }
    assert_eq!(blocks(&c), "two.example");
    assert!(backup_since(&c).await.is_some());
}

/// A first source that isn't read for what `change` does gives way within hours. Whoever has the backup's name is
/// no better. Each source that is a `stranger`'s has its alert, until that source is read again.
async fn gives_way_soon(stranger: bool, change: impl Fn(&mut GitLab, bool)) {
    let places = Places::new().await;
    let (time, c) = (&places.time, places.core().await);
    // A minute newer than the build in place.
    places.push_backup(2, "two.example", -1);
    places.push(2, "stranger.example");
    change(&mut places.gitlab(), true);
    check_after(&c, time, 1).await;
    check_after(&c, time, 1).await;
    assert_eq!((blocks(&c), backup_since(&c).await), ("one.example".into(), None));
    assert!(!open(&c, "feed_provider_on_backup").await);
    check_after(&c, time, 1).await;
    assert_eq!(blocks(&c), "two.example");
    assert!(open(&c, "feed_provider_on_backup").await);
    assert_eq!(open(&c, "feed_provider_other_account").await, stranger);

    places.github().account = Some(1);
    places.push_backup(3, "stranger.example", 0);
    check_after(&c, time, 1).await;
    assert_eq!(blocks(&c), "two.example");
    assert!(open(&c, "feed_provider_other_account:backup").await);

    // It is the account's again, with other lists that are no newer than those in use.
    change(&mut places.gitlab(), false);
    check_after(&c, time, 1).await;
    assert_eq!(blocks(&c), "two.example");
    assert!(!open(&c, "feed_provider_other_account").await);
    places.push(4, "four.example");
    check_after(&c, time, 1).await;
    assert_eq!(blocks(&c), "four.example");
    for kind in ["on_backup", "other_account", "other_account:backup"] {
        assert!(!open(&c, &format!("feed_provider_{kind}")).await, "{kind}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_project_that_is_gone() {
    gives_way_soon(false, |g, gone| {
        g.project = if gone { "hagezi/gone" } else { "hagezi/mirror" }.into();
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_project_that_a_stranger_has() {
    gives_way_soon(true, |g, gone| g.account = if gone { 1 } else { gitlab::ACCOUNT }).await;
}

/// However long it lasts.
#[tokio::test(flavor = "multi_thread")]
async fn a_rate_limit_is_no_reason_for_the_backup() {
    let places = Places::new().await;
    let (time, c) = (&places.time, places.core().await);
    places.push(2, "two.example");
    places.gitlab().quota = Some(0);
    places.srv.clear();
    for _ in 0..5 {
        check_after(&c, time, 8).await;
    }
    assert_eq!((places.asked("github.com"), backup_since(&c).await), (0, None));
}

/// A backup that fails too, or has only an older build, changes nothing: the lists stay, and the provider is down.
#[tokio::test(flavor = "multi_thread")]
async fn a_backup_that_is_no_better() {
    let places = Places::new().await;
    places.push_backup(1, "older.example", 60 * 24);
    let (time, c) = (&places.time, places.core().await);
    places.gitlab().down = true;
    for down in [true, false] {
        places.github().down = down;
        for _ in 0..4 {
            check_after(&c, time, 9).await;
        }
        assert!(places.asked("github.com") > 0);
        assert_eq!((blocks(&c), backup_since(&c).await), ("one.example".into(), None));
        assert!(open(&c, "feed_provider_down").await);
    }
}

/// A held list of the backup isn't confirmed once the preset is removed, however long it has waited: the first source,
/// which still has the older one, is the only one then, and what it has replaces the held list.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_list_is_not_confirmed_by_the_source_without_it() {
    let places = Places::new().await;
    let (time, c) = (&places.time, places.core().await);
    places.push_backup(1, "one.example", 4);
    places.gitlab().down = true;
    for _ in 0..4 {
        check_after(&c, time, 9).await;
    }
    assert!(backup_since(&c).await.is_some());

    let path = format!("/feeds/{TIF}");
    let view = send(&c, Method::GET, &format!("{path}/resolved"), &Value::Null).await;
    let mut feed = view["stored"].clone();
    feed["update_gates"] = json!({"max_change_ratio": 0.1, "min_change_allowance": 1, "confirm_after": "2h"});
    send(&c, Method::PUT, &path, &feed).await;
    config_seen(&c).await;
    places.push_backup(2, "two.example", 0);
    check_after(&c, time, 1).await;
    let held = send(&c, Method::GET, &format!("{path}/runs?limit=1"), &Value::Null).await["items"][0].clone();
    assert_eq!(held["status"], "held", "{held}");

    places.gitlab().down = false;
    let config = json!({"project": "hagezi/mirror", "folder": "dns-blocklists"});
    edit(&c, "config", config).await;
    edit(&c, "preset", Value::Null).await;
    for _ in 0..2 {
        check_after(&c, time, 3).await;
        assert_eq!(blocks(&c), "one.example");
    }
    let run = send(
        &c,
        Method::GET,
        &format!("{path}/runs/{}", held["id"]),
        &Value::Null,
    )
    .await;
    assert_eq!(run["run"]["status"], "rejected", "{run}");
    assert_eq!(run["run"]["confirmed_at"], Value::Null, "{run}");
}

/// The provider's own token goes to its own server alone. Without the preset, or with another source, there is no
/// backup any more.
#[tokio::test(flavor = "multi_thread")]
async fn the_backup_is_the_presets() {
    let places = Places::new().await;
    let (time, c) = (&places.time, places.core().await);
    places.push_backup(1, "one.example", 4);
    send(&c, Method::PUT, "/secrets/lab", &json!({"value": "glpat-secret"})).await;
    edit(&c, "config", json!({"token": "${secret:lab}"})).await;
    places.gitlab().token = Some("glpat-secret".into());
    places.gitlab().down = true;
    places.srv.clear();
    for _ in 0..4 {
        check_after(&c, time, 9).await;
    }
    assert!(backup_since(&c).await.is_some());
    let seen = places.srv.seen();
    let (own, others): (Vec<_>, Vec<_>) = seen.iter().partition(|s| s.host == "gitlab.com");
    assert!(own.iter().all(|s| s.header("authorization").is_some()));
    assert!(!others.is_empty() && others.iter().all(|s| s.header("authorization").is_none()));

    // An edit that stays at the source ends nothing, and the first source is a build behind when it is back.
    places.push_backup(2, "two.example", 0);
    check_after(&c, time, 1).await;
    places.gitlab().down = false;
    places.gitlab().token = None;
    edit(&c, "config", json!({})).await;
    check_after(&c, time, 1).await;
    assert_eq!(blocks(&c), "two.example");
    assert!(backup_since(&c).await.is_some());

    // The alert goes with the provider, and comes back with it.
    edit(&c, "enabled", json!(false)).await;
    wait_until("the alert to end", async || {
        !open(&c, "feed_provider_on_backup").await
    })
    .await;
    let status = send(&c, Method::GET, "/feed-providers/hagezi/status", &Value::Null).await;
    assert!(status.get("backup").is_none(), "{status}");
    edit(&c, "enabled", json!(true)).await;
    check_after(&c, time, 1).await;
    assert!(open(&c, "feed_provider_on_backup").await);

    edit(
        &c,
        "config",
        json!({"project": "hagezi/mirror", "folder": "dns-blocklists", "branch": "main"}),
    )
    .await;
    assert_eq!(backup_since(&c).await, None);
    wait_until("the alert to end", async || {
        !open(&c, "feed_provider_on_backup").await
    })
    .await;
}
