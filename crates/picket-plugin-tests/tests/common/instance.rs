//! A running core whose API the tests use.
#![allow(dead_code, reason = "each test program uses a part")]

#[path = "../../../../apps/picket-core/tests/common/snapshot.rs"]
mod snapshot;

use std::path::Path;
use std::time::Duration;

use picket_core::instance::{InitOptions, InitOutcome};
use picket_core::run::{RunInfo, StartOptions};
use picket_core::state::SharedState;
use picket_provider_sdk::testkit::{Reply, TestServer};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

pub struct Core {
    pub dir: tempfile::TempDir,
    pub password: String,
    pub state: SharedState,
    pub info: RunInfo,
    pub stop: CancellationToken,
    pub session: String,
}

impl Drop for Core {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

/// The program as the plugin `name` in `version`: another file for each.
pub fn program(name: &str, version: &str) -> Vec<u8> {
    let mut file = std::fs::read(env!("CARGO_BIN_EXE_picket-plugin-tests")).unwrap();
    file.extend(format!("\nplugin {name} {version}").bytes());
    file
}

pub fn options(srv: &TestServer) -> StartOptions {
    StartOptions {
        feed_http: picket_download::testkit::http_options(srv),
        any_port: true,
        clock_synced: Some(true),
        disk_watch: false,
        ..Default::default()
    }
}

pub async fn server() -> TestServer {
    TestServer::start(&["lists.example"], |s| {
        if s.header("x-api-key") == Some("the key") || s.path == "/open" {
            Reply::ok("one.example\n")
        } else {
            Reply::status(403)
        }
    })
    .await
}

pub async fn start(opts: StartOptions) -> Core {
    let dir = tempfile::tempdir().unwrap();
    let out: InitOutcome = picket_core::instance::init(&InitOptions {
        data_dir: dir.path().to_path_buf(),
        ..Default::default()
    })
    .unwrap();
    let db = picket_core::db::DbOptions::core(dir.path());
    let c = picket_core::db::open_connection(&db, 1024).unwrap();
    c.execute(
        r#"INSERT OR REPLACE INTO settings(key, value_json) VALUES ('web.tls', '"off"')"#,
        [],
    )
    .unwrap();
    drop(c);
    start_in(dir, out.password, opts).await
}

pub async fn start_in(dir: tempfile::TempDir, password: String, opts: StartOptions) -> Core {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        drop(rustls::crypto::aws_lc_rs::default_provider().install_default());
    }
    let stop = CancellationToken::new();
    let (state, info) = picket_core::run::start_with(dir.path(), stop.clone(), opts)
        .await
        .unwrap();
    let session = session(&state);
    Core {
        dir,
        password,
        state,
        info,
        stop,
        session,
    }
}

pub fn session(state: &SharedState) -> String {
    let sessions = &state.auth.sessions;
    let limits = picket_core::web::session::Limits::of(&state.settings());
    let admin = picket_core::web::auth::Identity::local_admin();
    sessions.create(admin, sessions.generation(), limits).unwrap().0
}

/// Starts a core on what `c`'s has on its disk now, as after a kill.
pub async fn killed_and_started(c: Core, opts: StartOptions) -> Core {
    changed_offline(c, opts, |_| {}).await
}

/// The same, with `change` made to the data directory before the start.
pub async fn changed_offline(c: Core, opts: StartOptions, change: impl FnOnce(&Path)) -> Core {
    let dir = tempfile::tempdir().unwrap();
    snapshot::snapshot_dir(c.dir.path(), dir.path());
    let password = c.password.clone();
    drop(c);
    change(dir.path());
    start_in(dir, password, opts).await
}

impl Core {
    pub fn request(&self, method: Method, path: &str) -> reqwest::RequestBuilder {
        self.request_as(&self.session, method, path)
    }

    pub fn request_as(&self, session: &str, method: Method, path: &str) -> reqwest::RequestBuilder {
        reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(60))
            .build()
            .unwrap()
            .request(
                method,
                format!("http://127.0.0.1:{}/api/ui/v1{path}", self.info.web.admin.port()),
            )
            .header("cookie", format!("picket-session={session}"))
            .header("X-Picket-UI", "1")
    }

    pub async fn send(&self, method: Method, path: &str, body: Value) -> (StatusCode, Value) {
        answer(self.request(method, path).json(&body)).await
    }

    pub async fn get(&self, path: &str) -> Value {
        let (status, body) = answer(self.request(Method::GET, path)).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        body
    }

    pub async fn permit(&self) -> String {
        let body = json!({"size": 50 << 20});
        let (status, body) = self.send(Method::POST, "/plugin-uploads", body).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["id"].as_str().unwrap().to_owned()
    }

    pub async fn put(&self, permit: &str, file: Vec<u8>) -> (StatusCode, Value) {
        let path = format!("/plugin-uploads/{permit}?file_name=example");
        let request = self.request(Method::PUT, &path);
        answer(
            request
                .header("content-type", "application/octet-stream")
                .body(file),
        )
        .await
    }

    /// Uploads and installs a plugin; returns the summary.
    pub async fn upload(&self, name: &str, version: &str) -> Value {
        let permit = self.permit().await;
        let (status, summary) = self.put(&permit, program(name, version)).await;
        assert_eq!(status, StatusCode::OK, "{summary}");
        let path = format!("/plugin-uploads/{permit}/install");
        let (status, body) = self.send(Method::POST, &path, json!({})).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        summary
    }

    pub async fn plugin(&self) -> Value {
        self.get("/plugins").await["items"][0].clone()
    }

    /// What Core's log has of the plugin `module`, the newest first.
    pub async fn log_of(&self, module: &str) -> String {
        let path = format!("/diagnostics/core?component=plugin:{module}");
        self.get(&path).await["items"].to_string()
    }

    /// How many files the plugins' folder has, and uploads in the staging folder.
    pub fn files(&self) -> (usize, usize) {
        let names = |d: &str| {
            let entries = std::fs::read_dir(self.dir.path().join(d)).into_iter().flatten();
            entries
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect::<Vec<_>>()
        };
        let staged = names("staging").iter().filter(|n| n.contains("plugin")).count();
        (names("plugins").len(), staged)
    }

    pub async fn last_check(&self) -> Value {
        self.get("/feed-providers/list/checks").await["items"][0].clone()
    }

    /// Waits for the first check of `list` after the check `before`, and says whether it was a success.
    pub async fn checked_after(&self, before: &Value) -> bool {
        let mut last = Value::Null;
        until("the check", async || {
            last = self.last_check().await;
            last["id"].as_i64() > before["id"].as_i64() && !self.state.feeds.is_checking("list")
        })
        .await;
        last["ok"] == true
    }

    /// Checks the provider `list` and says whether that was a success. A check that core makes by itself, because
    /// the source or the module changed, comes first and doesn't count: for that one, [`Self::checked_after`].
    pub async fn check(&self) -> bool {
        let edited = *self.state.config.subscribe().borrow();
        let mut before = Value::Null;
        for _ in 0..5 {
            // Core stores a check before the check has ended. One asked for in between has to wait for the
            // shortest interval, which is longer than a test waits.
            let feeds = &self.state.feeds;
            until(
                "the feeds to see the edit, and the check under way to end",
                async || feeds.config_seen().get() >= edited && !feeds.is_checking("list"),
            )
            .await;
            before = self.last_check().await;
            feeds.clear_last_check("list");
            let (status, body) = self
                .send(Method::POST, "/feed-providers/list/check", json!({}))
                .await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            // Else a check of core's own came first.
            if body["result"] == "started" {
                break;
            }
        }
        self.checked_after(&before).await
    }
}

pub async fn answer(request: reqwest::RequestBuilder) -> (StatusCode, Value) {
    let r = request.send().await.unwrap();
    let status = r.status();
    (
        status,
        serde_json::from_str(&r.text().await.unwrap()).unwrap_or(Value::Null),
    )
}

pub async fn until(what: &str, mut done: impl AsyncFnMut() -> bool) {
    let wait = async {
        while !done().await {
            // flaky-ok: a deadline limits the wait, which ends with the state it is for
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let done = tokio::time::timeout(Duration::from_secs(100), wait).await;
    done.unwrap_or_else(|_| panic!("timed out waiting for {what}"));
}

pub fn provider(url: &str) -> Value {
    json!({
        "id": "list", "name": "The list", "module": "example_list", "enabled": true,
        "config": {"url": url}, "trigger": {"kind": "cron", "cron": picket_core::clock::far_away_schedule()},
        "files": [{"match": "domains.txt", "feed": {"format": "plain"}}]
    })
}

/// Changes `core.db` while no core runs.
pub fn sql(dir: &Path, text: &str) {
    let opts = picket_core::db::DbOptions::core(dir);
    let db = picket_core::db::open_connection(&opts, 1024).unwrap();
    db.execute_batch(text).unwrap();
}
