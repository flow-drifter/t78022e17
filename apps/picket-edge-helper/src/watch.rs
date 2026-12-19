//! Event-driven firewall change watchers for the engine thread.
//!
//! Legacy `iptables`/`iptables-restore` acquires `flock` on `/run/xtables.lock` opened
//! read-only (`O_RDONLY | O_CREAT`) and closes it when finished, emitting `IN_CLOSE_NOWRITE`.
//! Watching `/run/xtables.lock` directly (never the whole `/run` directory) lets the helper
//! react to external firewall changes within a short debounce while keeping idle table checks on
//! a 10 s backstop. Any watch loss, file replacement, or error automatically falls back to the
//! 2 s re-assert interval and re-arms once the file is present again.

use std::ffi::CStr;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;

use rustix::event::{self, PollFd, PollFlags};
use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};
use rustix::io::Errno;
use rustix::pipe::{self, PipeFlags};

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

/// Handle to a background Linux inotify watcher thread. Dropping it closes the shutdown pipe and
/// joins the watcher thread so disarming or shutting down never leaks threads or descriptors.
pub struct WatchHandle {
    stop_tx: Option<OwnedFd>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for WatchHandle {
    fn drop(&mut self) {
        // Closing the write end delivers POLLHUP to the watcher thread's `poll`.
        drop(self.stop_tx.take());
        if let Some(h) = self.thread.take() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort watcher thread join during disarm or shutdown"
            )]
            let _ = h.join();
        }
    }
}

fn spawn_inotify<F>(name: &str, target: &Path, flags: WatchFlags, mut on_event: F) -> io::Result<WatchHandle>
where
    F: FnMut(io::Result<(ReadFlags, Option<&CStr>)>) + Send + 'static,
{
    let inotify_fd = inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC).map_err(io::Error::from)?;
    let _wd = inotify::add_watch(&inotify_fd, target, flags).map_err(io::Error::from)?;
    let (stop_rx, stop_tx) =
        pipe::pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK).map_err(io::Error::from)?;
    let thread = std::thread::Builder::new()
        .name(name.into())
        .spawn(move || run_inotify_loop(inotify_fd, stop_rx, &mut on_event))?;
    Ok(WatchHandle {
        stop_tx: Some(stop_tx),
        thread: Some(thread),
    })
}

fn run_inotify_loop<F>(inotify_fd: OwnedFd, stop_rx: OwnedFd, on_event: &mut F)
where
    F: FnMut(io::Result<(ReadFlags, Option<&CStr>)>),
{
    let mut buf = [MaybeUninit::<u8>::uninit(); 4096];
    loop {
        let mut fds = [
            PollFd::new(&inotify_fd, PollFlags::IN),
            PollFd::new(&stop_rx, PollFlags::IN),
        ];
        match event::poll(&mut fds, None) {
            Ok(_) => {}
            Err(Errno::INTR) => continue,
            Err(e) => {
                on_event(Err(io::Error::from(e)));
                return;
            }
        }
        if !fds[1].revents().is_empty() {
            return;
        }
        let revents = fds[0].revents();
        if revents.intersects(PollFlags::ERR | PollFlags::HUP | PollFlags::NVAL) {
            on_event(Err(io::Error::other("inotify descriptor closed or errored")));
            return;
        }
        if !revents.contains(PollFlags::IN) {
            continue;
        }
        let mut reader = inotify::Reader::new(&inotify_fd, &mut buf);
        loop {
            match reader.next() {
                Ok(ev) => {
                    on_event(Ok((ev.events(), ev.file_name())));
                    // Return to `poll` after draining one kernel read batch so a sustained
                    // event burst cannot starve the shutdown pipe.
                    if reader.is_buffer_empty() {
                        break;
                    }
                }
                Err(Errno::AGAIN) => break,
                Err(Errno::INTR) => continue,
                Err(e) => {
                    on_event(Err(io::Error::from(e)));
                    return;
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileId {
    dev: u64,
    ino: u64,
}

fn file_id(path: &Path) -> io::Result<FileId> {
    let md = std::fs::metadata(path)?;
    if !md.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"));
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
    watcher: Option<WatchHandle>,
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
        let flags = WatchFlags::CLOSE_WRITE
            | WatchFlags::CLOSE_NOWRITE
            | WatchFlags::DELETE_SELF
            | WatchFlags::MOVE_SELF
            | WatchFlags::ATTRIB;
        let healthy = Arc::new(AtomicBool::new(true));
        let cb_healthy = healthy.clone();
        let cb_path = self.path.clone();
        let cb_shared = self.shared.clone();
        let cb_etx = self.etx.clone();
        let watcher = match spawn_inotify("lock-watch", &self.path, flags, move |res| {
            handle_lock_event(res, &cb_path, before, &cb_healthy, &cb_shared, &cb_etx);
        }) {
            Ok(w) => w,
            Err(e) => {
                self.log_unhealthy(&e.to_string());
                return false;
            }
        };
        // Reject a lock file replaced between stat and watch registration.
        match file_id(&self.path) {
            Ok(after) if after == before => {}
            Ok(_) => {
                drop(watcher);
                self.log_unhealthy("lock file replaced while arming watcher");
                return false;
            }
            Err(e) => {
                drop(watcher);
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
    res: io::Result<(ReadFlags, Option<&CStr>)>,
    path: &Path,
    expected: FileId,
    healthy: &AtomicBool,
    shared: &Shared,
    etx: &SyncSender<Cmd>,
) {
    match res {
        Ok((flags, _)) => {
            if flags.contains(ReadFlags::QUEUE_OVERFLOW) {
                tracing::warn!(
                    path = %path.display(),
                    "xtables lock watcher queue overflowed; running full re-assert"
                );
                wake(shared, etx, WAKE_WATCH_EVENT);
            }
            if flags.intersects(ReadFlags::CLOSE_WRITE | ReadFlags::CLOSE_NOWRITE) {
                wake(shared, etx, WAKE_LOCK);
            }
            if flags.intersects(
                ReadFlags::DELETE_SELF | ReadFlags::MOVE_SELF | ReadFlags::IGNORED | ReadFlags::UNMOUNT,
            ) {
                if healthy.swap(false, Ordering::AcqRel) {
                    tracing::warn!(
                        path = %path.display(),
                        "xtables lock removed or moved; falling back to 2 s re-assert"
                    );
                }
                wake(shared, etx, WAKE_WATCH_EVENT);
            } else if flags.contains(ReadFlags::ATTRIB) {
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
pub fn watch_udapi(path: &Path, shared: Arc<Shared>, etx: SyncSender<Cmd>) -> Option<WatchHandle> {
    let dir = path.parent()?;
    if !std::fs::metadata(dir).is_ok_and(|m| m.is_dir()) {
        return None;
    }
    let name = path.file_name()?.as_bytes().to_vec();
    let flags = WatchFlags::MODIFY
        | WatchFlags::CREATE
        | WatchFlags::DELETE
        | WatchFlags::MOVED_FROM
        | WatchFlags::MOVED_TO
        | WatchFlags::ATTRIB
        | WatchFlags::CLOSE_WRITE
        | WatchFlags::ONLYDIR;
    let cb_path = path.to_path_buf();
    spawn_inotify("udapi-watch", dir, flags, move |res| match res {
        Ok((flags, ev_name))
            if flags.contains(ReadFlags::QUEUE_OVERFLOW)
                || ev_name.is_some_and(|n| n.to_bytes() == name.as_slice()) =>
        {
            wake(&shared, &etx, WAKE_STATE);
        }
        Ok(_) => {}
        Err(e) => {
            tracing::warn!(
                path = %cb_path.display(),
                error = %e,
                "UniFi state file watcher stopped"
            );
        }
    })
    .map_err(|e| tracing::warn!(error = %e, "cannot watch UniFi's state file"))
    .ok()
}
