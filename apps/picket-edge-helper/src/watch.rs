//! Event-driven firewall change watchers for the engine thread.
//!
//! Legacy `iptables`/`iptables-restore` acquires `flock` on `/run/xtables.lock` opened
//! read-only (`O_RDONLY | O_CREAT`) and closes it when finished, emitting `IN_CLOSE_NOWRITE`.
//! Watching `/run/xtables.lock` directly (never the whole `/run` directory) lets the helper
//! react to external firewall changes within a short debounce while keeping idle table checks on
//! a 10 s backstop. Any watch loss, file replacement, or error automatically falls back to the
//! 2 s re-assert interval and re-arms once the file is present again.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;

use notify::event::{AccessKind, ModifyKind};
use notify::{Config, Event, EventKind, EventKindMask, RecommendedWatcher, RecursiveMode, Watcher};

use crate::engine::Cmd;
use crate::shared::{Shared, WAKE_LOCK, WAKE_STATE, WAKE_WATCH_EVENT};

/// Lock file opened and closed by legacy `iptables` / `iptables-restore` on every table write.
pub const XTABLES_LOCK: &str = "/run/xtables.lock";
/// UniFi's udapi state file, written on controller re-provisioning.
pub const UDAPI_STATE: &str = "/data/udapi-config/ubios-udapi-server/ubios-udapi-server.state";

/// Sets coalesced wake `bits` and sends a `Cmd::Trigger` only on the 0→non-zero transition,
/// keeping bursts bounded to at most one or two queued trigger messages while the engine is busy.
pub fn wake(shared: &Shared, etx: &SyncSender<Cmd>, bits: u8) {
    if shared.request_wake(bits) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort channel send; a full queue already wakes the engine, or it has stopped"
        )]
        let _ = etx.try_send(Cmd::Trigger);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileId {
    dev: u64,
    ino: u64,
}

fn file_id(path: &Path) -> std::io::Result<FileId> {
    let md = std::fs::metadata(path)?;
    if !md.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(FileId {
        dev: md.dev(),
        ino: md.ino(),
    })
}

/// Direct inotify watcher on the xtables lock file with automatic inode verification and re-arm.
pub struct LockWatch {
    path: PathBuf,
    shared: Arc<Shared>,
    etx: SyncSender<Cmd>,
    /// Shared with the active watcher's callback; a fresh `Arc` is allocated on each re-arm so
    /// an old callback can never flip the new watch's health flag.
    healthy: Arc<AtomicBool>,
    watcher: Option<RecommendedWatcher>,
    watched_id: Option<FileId>,
    logged_unhealthy: bool,
}

impl LockWatch {
    /// Creates the watcher and immediately attempts to arm it on `path`. Failure is non-fatal:
    /// the engine falls back to 2 s table re-asserts and calls [`Self::maintain`] to re-arm.
    pub fn new(path: PathBuf, shared: Arc<Shared>, etx: SyncSender<Cmd>) -> Self {
        let mut watch = Self {
            path,
            shared,
            etx,
            healthy: Arc::new(AtomicBool::new(false)),
            watcher: None,
            watched_id: None,
            logged_unhealthy: false,
        };
        if watch.try_arm() {
            tracing::info!(path = %watch.path.display(), "watching xtables lock for firewall changes");
        }
        watch
    }

    /// True while a live watch is attached to the lock file and has not observed removal or error.
    pub fn is_healthy(&self) -> bool {
        self.watcher.is_some() && self.healthy.load(Ordering::Acquire)
    }

    /// Confirms that a healthy watch still points at the current inode of `self.path`, or tries
    /// to re-arm an unhealthy watch. Returns whether the watch is healthy afterwards.
    pub fn maintain(&mut self) -> bool {
        if self.is_healthy() {
            if file_id(&self.path).ok() == self.watched_id {
                return true;
            }
            tracing::warn!(
                path = %self.path.display(),
                "xtables lock inode changed; re-arming watcher"
            );
            self.disarm();
        }
        let was_unhealthy = self.logged_unhealthy;
        if self.try_arm() {
            if was_unhealthy {
                tracing::info!(path = %self.path.display(), "xtables lock watcher re-armed");
            }
            true
        } else {
            false
        }
    }

    fn disarm(&mut self) {
        self.watcher = None;
        self.watched_id = None;
        self.healthy.store(false, Ordering::Release);
    }

    fn try_arm(&mut self) -> bool {
        self.disarm();
        let before = match file_id(&self.path) {
            Ok(id) => id,
            Err(e) => {
                self.log_unhealthy(&e.to_string());
                return false;
            }
        };
        let config = Config::default().with_event_kinds(
            EventKindMask::ACCESS_CLOSE
                | EventKindMask::ACCESS_CLOSE_NOWRITE
                | EventKindMask::REMOVE
                | EventKindMask::MODIFY_NAME
                | EventKindMask::MODIFY_META,
        );
        let healthy = Arc::new(AtomicBool::new(true));
        let cb_healthy = healthy.clone();
        let cb_path = self.path.clone();
        let cb_shared = self.shared.clone();
        let cb_etx = self.etx.clone();
        let mut watcher = match RecommendedWatcher::new(
            move |res: notify::Result<Event>| {
                handle_lock_event(res, &cb_path, before, &cb_healthy, &cb_shared, &cb_etx);
            },
            config,
        ) {
            Ok(w) => w,
            Err(e) => {
                self.log_unhealthy(&e.to_string());
                return false;
            }
        };
        if let Err(e) = watcher.watch(&self.path, RecursiveMode::NonRecursive) {
            self.log_unhealthy(&e.to_string());
            return false;
        }
        // Reject a lock file replaced between stat and watch registration.
        match file_id(&self.path) {
            Ok(after) if after == before => {}
            Ok(_) => {
                self.log_unhealthy("lock file replaced while arming watcher");
                return false;
            }
            Err(e) => {
                self.log_unhealthy(&e.to_string());
                return false;
            }
        }
        self.healthy = healthy;
        self.watcher = Some(watcher);
        self.watched_id = Some(before);
        self.logged_unhealthy = false;
        true
    }

    fn log_unhealthy(&mut self, error: &str) {
        if !self.logged_unhealthy {
            tracing::warn!(
                path = %self.path.display(),
                error,
                "cannot watch xtables lock; relying on 2 s re-assert"
            );
            self.logged_unhealthy = true;
        }
    }
}

fn handle_lock_event(
    res: notify::Result<Event>,
    path: &Path,
    expected: FileId,
    healthy: &AtomicBool,
    shared: &Shared,
    etx: &SyncSender<Cmd>,
) {
    match res {
        Ok(ev) => {
            if ev.need_rescan() {
                tracing::warn!(
                    path = %path.display(),
                    "xtables lock watcher queue overflowed; running full re-assert"
                );
                wake(shared, etx, WAKE_WATCH_EVENT);
            }
            match ev.kind {
                EventKind::Access(AccessKind::Close(_)) => {
                    wake(shared, etx, WAKE_LOCK);
                }
                EventKind::Remove(_) | EventKind::Modify(ModifyKind::Name(_)) => {
                    if healthy.swap(false, Ordering::AcqRel) {
                        tracing::warn!(
                            path = %path.display(),
                            "xtables lock removed or moved; falling back to 2 s re-assert"
                        );
                    }
                    wake(shared, etx, WAKE_WATCH_EVENT);
                }
                EventKind::Modify(ModifyKind::Metadata(_)) => {
                    // Unlinking an open file drops its link count (IN_ATTRIB) before DELETE_SELF.
                    if file_id(path).ok() != Some(expected) {
                        if healthy.swap(false, Ordering::AcqRel) {
                            tracing::warn!(
                                path = %path.display(),
                                "xtables lock replaced; falling back to 2 s re-assert"
                            );
                        }
                        wake(shared, etx, WAKE_WATCH_EVENT);
                    }
                }
                _ => {}
            }
        }
        Err(e) => {
            if healthy.swap(false, Ordering::AcqRel) {
                tracing::warn!(
                    path = %path.display(),
                    error = %e,
                    "xtables lock watcher error; falling back to 2 s re-assert"
                );
            }
            wake(shared, etx, WAKE_WATCH_EVENT);
        }
    }
}

/// inotify on UniFi's state file (watching its parent directory, as UniFi may atomically replace
/// the file).
pub fn watch_udapi(path: &Path, shared: Arc<Shared>, etx: SyncSender<Cmd>) -> Option<RecommendedWatcher> {
    let dir = path.parent()?;
    if !std::fs::metadata(dir).is_ok_and(|m| m.is_dir()) {
        return None;
    }
    let name = path.file_name()?.to_owned();
    let mut w = notify::recommended_watcher(move |res: notify::Result<Event>| {
        if let Ok(ev) = res
            && (ev.need_rescan() || ev.paths.iter().any(|p| p.file_name() == Some(name.as_os_str())))
        {
            wake(&shared, &etx, WAKE_STATE);
        }
    })
    .map_err(|e| tracing::warn!(error = %e, "inotify unavailable for UniFi state file"))
    .ok()?;
    w.watch(dir, RecursiveMode::NonRecursive)
        .map_err(|e| tracing::warn!(error = %e, "cannot watch UniFi's state file"))
        .ok()?;
    Some(w)
}
