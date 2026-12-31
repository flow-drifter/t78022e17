//! Test doubles for a module's own tests (feature `testkit`):
//!
//! - [`TestServer`]: an in-process HTTPS server with scripted replies and request capture, and
//!   [`TestServer::client`], a download HTTP client that reaches it under the real host names
//!   and follows redirects, or returns them, as the host's client does.
//! - [`cancel_while_reading`]: cancels a check in the middle of a body.
//! - [`Staging`]: a staging directory for [`crate::download::Ctx`], removed when dropped, and
//!   [`Staging::ctx`], a check's context on it.
//! - [`checked`]: what the host keeps of a changed file, for the next check of it.
//! - [`ManualClock`]: a wall clock a test sets by hand.
//! - [`MockHttp`] and [`MockDns`]: lookup HTTP and DNS server clients answering from a closure
//!   and recording what they were sent.
//! - [`MemoryStore`]: the providers' own secrets and maintenance tasks, kept as the host keeps
//!   them, and [`MemoryStore::run_due`] to run due tasks as the host does.
//!
//! None of them has a proxy: the host applies a provider's proxy in its own clients, which the
//! module never sees.

#![allow(clippy::expect_used, reason = "a test double: a failure is the test's report")]

mod client;
mod lookup;
mod server;
mod store;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::Clock;
use crate::download::{CheckError, CheckOutcome, Ctx, LastRun};
use crate::time::Timestamp;

pub use client::{TestClient, cancel_while_reading};
pub use lookup::{MockDns, MockHttp, connections};
pub use server::{Reply, ReplyBody, Seen, TestServer, tar, tls_server};
use std::io::Write as _;
use std::sync::PoisonError;
pub use store::MemoryStore;

/// Gzip-compresses `input`, for module archive tests.
pub fn gzip(input: &[u8]) -> Vec<u8> {
    let mut out = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    out.write_all(input).expect("write gzip body");
    out.finish().expect("finish gzip stream")
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A staging directory for a test's checks, removed with what is left in it when dropped.
#[derive(Debug)]
pub struct Staging(PathBuf);

impl Staging {
    pub fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "picket-staging-{}",
            hex::encode(rand::random::<[u8; 8]>())
        ));
        std::fs::create_dir(&dir).expect("create a staging directory");
        Self(dir)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    /// A check's context, with `srv` as the internet and a download limit of 1 MiB.
    pub fn ctx(&self, srv: &TestServer) -> Ctx {
        Ctx::new(srv.client(), "test", self.path(), 1 << 20, Default::default())
    }

    /// The files in it now, also in folders (a test checks that nothing was left behind). A check's
    /// scratch folder stays until its context is dropped.
    pub fn files(&self) -> usize {
        fn count(dir: &Path) -> usize {
            let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
            entries
                .map(|e| match e.file_type() {
                    Ok(t) if t.is_dir() => count(&e.path()),
                    _ => 1,
                })
                .sum()
        }
        count(&self.0)
    }
}

impl Default for Staging {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of a test directory"
        )]
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What the host keeps of a changed file (its next [`FileCheck::last`]) and the file's content.
///
/// [`FileCheck::last`]: crate::download::FileCheck::last
#[track_caller]
pub fn checked(outcome: Result<CheckOutcome, CheckError>) -> (LastRun, String) {
    match outcome {
        Ok(CheckOutcome::Changed {
            updated_at,
            version,
            state,
            file,
            ..
        }) => (
            LastRun {
                updated_at,
                version,
                state,
            },
            std::fs::read_to_string(file.path()).expect("read the staged file"),
        ),
        other => panic!("not a changed file: {other:?}"),
    }
}

/// A wall clock tests set by hand, synchronised unless a test says otherwise.
#[derive(Debug)]
pub struct ManualClock(Mutex<Timestamp>, std::sync::atomic::AtomicBool);

impl ManualClock {
    pub fn new(t: Timestamp) -> Arc<Self> {
        Arc::new(Self(Mutex::new(t), std::sync::atomic::AtomicBool::new(true)))
    }

    /// Sets what [`Clock::synced`] answers.
    pub fn set_synced(&self, synced: bool) {
        self.1.store(synced, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn set(&self, t: Timestamp) {
        *lock(&self.0) = t;
    }

    pub fn advance(&self, d: Duration) {
        let mut g = lock(&self.0);
        *g = g.checked_add(d).unwrap_or(Timestamp::MAX);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Timestamp {
        *lock(&self.0)
    }

    fn synced(&self) -> bool {
        self.1.load(std::sync::atomic::Ordering::SeqCst)
    }
}
