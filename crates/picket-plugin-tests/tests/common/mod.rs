#![allow(dead_code, reason = "each test program uses a part")]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use picket_download::Ctx;
use picket_download::process::{LogLine, Program};
use picket_provider_sdk::testkit::{Reply, Seen, Staging, TestServer};

/// The plugin of this name (`src/main.rs`).
pub fn program(name: &str) -> Program {
    Program::new(link(name))
}

/// The same, and what it writes: with a note of each line that can hold a name that people looked up.
pub fn listened(name: &str) -> (Program, Lines) {
    let lines = Lines::default();
    let to = lines.clone();
    let log = move |l: LogLine<'_>| to.lock().unwrap().push((l.text.to_owned(), l.names));
    (program(name).logged_by(Arc::new(log)), lines)
}

pub type Lines = Arc<Mutex<Vec<(String, bool)>>>;

/// The test program under another name.
pub fn link(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("plugins");
    std::fs::create_dir_all(&dir).unwrap();
    let link = dir.join(name);
    let target = std::path::Path::new(env!("CARGO_BIN_EXE_picket-plugin-tests"));
    // It can be there from another build profile, and other tests use it at this moment.
    if std::fs::read_link(&link).ok().as_deref() != Some(target) {
        let new = tempfile::tempdir_in(&dir).unwrap();
        std::os::unix::fs::symlink(target, new.path().join(name)).unwrap();
        std::fs::rename(new.path().join(name), &link).unwrap();
    }
    link
}

/// A server and a staging directory.
pub struct Bench {
    pub server: TestServer,
    pub staging: Staging,
}

impl Bench {
    pub async fn new(handler: impl Fn(&Seen) -> Reply + Send + Sync + 'static) -> Self {
        Self {
            server: TestServer::start(&["lists.example"], handler).await,
            staging: Staging::new(),
        }
    }

    pub fn ctx(&self) -> Ctx {
        self.staging.ctx(&self.server)
    }

    /// Waits until the staging directory is empty: a check's folder goes once its process has ended.
    pub async fn emptied(&self) {
        let dir = || std::fs::read_dir(self.staging.path()).unwrap();
        until("an empty folder", || dir().next().is_none()).await;
    }
}

/// Waits for `what`.
pub async fn until(what: &str, done: impl Fn() -> bool) {
    until_async(what, async || done()).await;
}

pub async fn until_async(what: &str, done: impl AsyncFn() -> bool) {
    let wait = async {
        while !done().await {
            // flaky-ok: a deadline limits the wait, which ends with the state it is for
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    };
    let done = tokio::time::timeout(Duration::from_secs(60), wait).await;
    done.unwrap_or_else(|_| panic!("no {what} after a minute"));
}
