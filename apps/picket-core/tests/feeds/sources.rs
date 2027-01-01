//! The sources of a preset's lists: read only while they belong to the preset's account.

use std::sync::{Arc, Mutex, MutexGuard};

use common::Core;
use common::feeds::{check_provider, open_entry_keys, ui, wait_until};
use common::gitlab::{self, GitLab};
use picket_core::alerts::{Alert, AlertState};
use picket_core::clock::{ManualTime, far_away_schedule};
use picket_core::run::StartOptions;
use picket_provider_sdk::testkit::TestServer;
use reqwest::Method;
use serde_json::{Value, json};

use crate::common;

const TIF: &str = "hagezi-adblock-tif";

/// HaGeZi's project, and the time.
struct Project {
    gitlab: Arc<Mutex<GitLab>>,
    srv: TestServer,
    time: ManualTime,
}

impl Project {
    async fn new() -> Self {
        let gitlab = Arc::new(Mutex::new(GitLab::new("hagezi/mirror", &[])));
        let srv = TestServer::start(&["gitlab.com"], gitlab::handler(&gitlab)).await;
        let time = ManualTime::new();
        let project = Self { gitlab, srv, time };
        project.push(1, "one.example");
        project
    }

    fn gitlab(&self) -> MutexGuard<'_, GitLab> {
        self.gitlab.lock().unwrap()
    }

    /// Build `n`, in which the first list blocks `name`, in the first place.
    fn push(&self, n: u32, name: &str) {
        let at = self.time.now();
        let (tif, ultimate) = (format!("||{name}^\n"), "||ultimate.example^\n");
        let files = [
            ("dns-blocklists/adblock/tif.txt", tif.as_str()),
            ("dns-blocklists/adblock/ultimate.txt", ultimate),
        ];
        let mut g = self.gitlab();
        g.commit(n, &files);
        g.commits = vec![(at.to_string(), true)];
    }

    fn options(&self) -> StartOptions {
        StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            feed_http: picket_download::testkit::http_options(&self.srv),
            time: Some(self.time.clone()),
            ..Default::default()
        }
    }

    /// A core with the preset, whose provider has checked once and is checked by hand from now on.
    async fn core(&self) -> Core {
        let patch = json!({"web": {"tls": "off", "session_idle": "12h"}});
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

/// Sets one field of what the provider stores.
async fn edit(c: &Core, field: &str, value: Value) {
    let view = send(c, Method::GET, "/feed-providers/hagezi/resolved", &Value::Null).await;
    let mut body = view["stored"].clone();
    body[field] = value;
    send(c, Method::PUT, "/feed-providers/hagezi", &body).await;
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
    time.advance(std::time::Duration::from_secs(hours * 3600));
    check_provider(c, "hagezi").await;
    wait_until("the check", || async { number(c, CHECKS).await > before }).await;
    idle(c).await;
}

async fn other_account(c: &Core) -> Option<Alert> {
    let key = "feed_provider_other_account:hagezi";
    c.state.alerts.get_by_key(key).await.unwrap()
}

/// Starts a core on a copy of `c`'s data directory, changed by `sql`.
async fn restarted(c: Core, project: &Project, sql: &str) -> Core {
    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    let db = rusqlite::Connection::open(dir.path().join("core.db")).unwrap();
    db.execute_batch(sql).unwrap();
    drop(db);
    common::start_core_in(dir, init, project.options()).await
}

/// A provider with lists in place from before there was a check of the account, also once restored, takes no
/// list of whoever has the name now. Its lists stay, and the next one of the account is taken. One alert lasts as
/// long.
#[tokio::test(flavor = "multi_thread")]
async fn a_strangers_list_is_never_taken() {
    let project = Project::new().await;
    let c = project.core().await;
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
    project.gitlab().account = 1;
    let forget = format!("UPDATE feed_state SET last_json = NULL WHERE feed_id = '{TIF}'");
    let c = restarted(c, &project, &forget).await;
    check_after(&c, &project.time, 1).await;
    refused(&c).await;
    project.push(2, "stranger.example");
    check_after(&c, &project.time, 1).await;
    refused(&c).await;

    // As an edit of the source does, or a source that is checked in full again.
    let forget = "UPDATE feed_state SET last_json = NULL; UPDATE feed_provider_state SET state_json = NULL;";
    let c = restarted(c, &project, forget).await;
    check_after(&c, &project.time, 1).await;
    refused(&c).await;
    // A check that fails for another reason says nothing of whose it is.
    project.gitlab().down = true;
    check_after(&c, &project.time, 1).await;
    project.gitlab().down = false;
    assert_eq!(other_account(&c).await.unwrap().state, AlertState::Open);

    project.gitlab().account = gitlab::ACCOUNT;
    project.push(3, "three.example");
    check_after(&c, &project.time, 1).await;
    assert_eq!(blocks(&c), "three.example");
    assert_eq!(other_account(&c).await.unwrap().state, AlertState::Resolved);

    // The copy's head is the one that was read last, and a source of one's own is no stranger's.
    project.gitlab().account = 1;
    project.push(4, "stranger.example");
    check_after(&c, &project.time, 1).await;
    project.gitlab().head = gitlab::head(3);
    check_after(&c, &project.time, 1).await;
    assert_eq!(other_account(&c).await.unwrap().state, AlertState::Open);
    edit(&c, "config", json!({"project": "mine/lists"})).await;
    check_after(&c, &project.time, 1).await;
    assert_eq!(other_account(&c).await.unwrap().state, AlertState::Resolved);
}
