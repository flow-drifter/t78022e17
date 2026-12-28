//! Bounded work on the SSD's files (docs/decisions/0031, "Work on a drive that hangs is given up").
//!
//! A drive that stops answering keeps a thread in the kernel, and nothing can end that thread. So no
//! caller waits for it without a limit: [`Storage::on_disk`] runs the work in a thread of its own and
//! gives it up once the drive counts as `stalled`. The caller gets an I/O error, as from a drive that
//! fails. Until the thread ends the SSD doesn't pass its checks again, so nothing new is written there
//! while an old write is still due.
//!
//! What was given up may still finish, and must do no harm then. It only returns what it found, and its
//! caller does the rest, or it writes and deletes files on the SSD: nothing new comes there until it has
//! ended, and what is there is checked again afterwards.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, OnceLock, PoisonError};
use std::time::Duration;

use picket_bundle::alloc::Allowance;
use tokio::sync::oneshot;
use tokio::time::Instant;

use crate::storage::{SsdFailure, SsdState, Storage};

/// Work that runs on for a quarter of [`crate::storage::CHECK_LIMIT`] (5 s) asks for a check of the
/// drive, which then has the whole limit (20 s) to answer.
const ASK: u32 = 4;
/// Work without any progress for six times the limit (2 minutes) is given up whatever the checks say:
/// some file systems answer them from memory (docs/edge-storage.md).
const NO_PROGRESS: u32 = 6;

thread_local! {
    /// The work this thread runs, if it is [`Storage::on_disk`]'s.
    static CURRENT: RefCell<Option<Arc<Turn>>> = const { RefCell::new(None) };
}

/// The drive answered the work this thread runs. For what reads pages or files deep inside it.
pub(crate) fn got_on() {
    CURRENT.with_borrow(|turn| {
        if let Some(turn) = turn {
            turn.progress();
        }
    });
}

/// The work that was given up and hasn't ended.
#[derive(Debug, Default)]
pub(crate) struct GivenUp {
    /// The SSD doesn't pass before this is zero.
    pub(crate) jobs: usize,
    bytes: u64,
    /// How often work on just this file was given up since the drive last answered it.
    files: HashMap<PathBuf, u32>,
}

/// Files counted in [`GivenUp::files`]. Past it all are forgotten.
const MAX_FILES: usize = 1024;

/// One piece of work, as it runs.
#[derive(Debug)]
pub struct Turn {
    asked: Instant,
    /// When it last got on, in milliseconds since it was asked for. Zero while it waits for a thread.
    progress: AtomicU64,
    bytes: AtomicU64,
    /// The step's allowance, and what was charged to it before this work's part.
    allowance: OnceLock<(Allowance, u64)>,
    given_up: AtomicBool,
}

impl Turn {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            asked: Instant::now(),
            progress: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            allowance: OnceLock::new(),
            given_up: AtomicBool::new(false),
        })
    }

    /// The drive answered. Work on a large file says so for each block.
    pub fn progress(&self) {
        let ms = u64::try_from(self.asked.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.progress.store(ms.max(1), Relaxed);
    }

    fn idle(&self) -> Duration {
        match self.progress.load(Relaxed) {
            0 => Duration::ZERO,
            last => self.asked.elapsed().saturating_sub(Duration::from_millis(last)),
        }
    }

    /// `bytes` that the work was given in memory count as in use while it is stuck.
    pub fn holds(&self, bytes: usize) {
        self.bytes
            .fetch_add(u64::try_from(bytes).unwrap_or(u64::MAX), Relaxed);
    }

    /// So does what is charged to `a` past `before`: what the work was given, and what it builds.
    pub fn counts(&self, a: &Allowance, before: u64) {
        self.allowance.get_or_init(|| (a.clone(), before));
    }

    /// Nobody waits for it any more.
    pub fn given_up(&self) -> bool {
        self.given_up.load(Relaxed)
    }
}

/// `from`, whose every read is progress.
pub(crate) fn reading<R: Read>(from: R) -> impl Read {
    Reading(from)
}

struct Reading<R>(R);

impl<R: Read> Read for Reading<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.0.read(buf)?;
        got_on();
        Ok(n)
    }
}

/// The work this thread runs reads `bytes` into memory.
pub(crate) fn reads_whole(bytes: u64) {
    // What a step reads is charged to its allowance already.
    CURRENT.with_borrow(|turn| {
        if let Some(turn) = turn.as_ref().filter(|t| t.allowance.get().is_none()) {
            turn.holds(usize::try_from(bytes).unwrap_or(usize::MAX));
        }
    });
}

pub(crate) fn stopped_answering() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "the SSD stopped answering")
}

impl Storage {
    pub(crate) fn on_ssd(&self, path: &Path) -> bool {
        self.ssd.as_ref().is_some_and(|s| path.starts_with(&s.root))
    }

    /// Whether the SSD takes work: while it passes its checks, and reads also while it is full or read-only.
    fn takes(&self, only_reads: bool) -> bool {
        self.ssd_passing() || only_reads && self.ssd_readable()
    }

    /// Whether one of `paths` is on the SSD, or an error if one is and that doesn't take the work.
    fn uses_ssd(&self, paths: &[&Path], only_reads: bool) -> io::Result<bool> {
        let on_ssd = paths.iter().any(|p| self.on_ssd(p));
        if on_ssd && !self.takes(only_reads) {
            return Err(io::Error::new(
                io::ErrorKind::ResourceBusy,
                "the SSD isn't in use",
            ));
        }
        Ok(on_ssd)
    }

    /// Runs `job`, which works on the files or directories `paths`, in a blocking thread. `held` is
    /// let go when it ends or is given up, not when the caller is cancelled. On internal storage it is
    /// waited for however long it takes.
    pub async fn on_disk<T, H>(
        self: &Arc<Self>,
        paths: &[&Path],
        held: H,
        job: impl FnOnce(&Turn) -> T + Send + 'static,
    ) -> io::Result<T>
    where
        T: Send + 'static,
        H: Send + 'static,
    {
        self.run_on_disk(paths, false, held, job).await
    }

    /// [`Self::on_disk`] for work that only reads, also from an SSD that is full or read-only.
    pub async fn read_in_use<T: Send + 'static>(
        self: &Arc<Self>,
        paths: &[&Path],
        job: impl FnOnce(&Turn) -> T + Send + 'static,
    ) -> io::Result<T> {
        self.run_on_disk(paths, true, (), job).await
    }

    /// [`Self::on_disk`] for a copy of `from` to `to`: also from an SSD that is full or read-only.
    pub async fn copy_file<T, H>(
        self: &Arc<Self>,
        from: &Path,
        to: &Path,
        held: H,
        job: impl FnOnce(&Turn) -> T + Send + 'static,
    ) -> io::Result<T>
    where
        T: Send + 'static,
        H: Send + 'static,
    {
        self.run_on_disk(&[from, to], !self.on_ssd(to), held, job).await
    }

    async fn run_on_disk<T, H>(
        self: &Arc<Self>,
        paths: &[&Path],
        only_reads: bool,
        held: H,
        job: impl FnOnce(&Turn) -> T + Send + 'static,
    ) -> io::Result<T>
    where
        T: Send + 'static,
        H: Send + 'static,
    {
        let on_ssd = self.uses_ssd(paths, only_reads)?;
        let file = match paths {
            [one] if on_ssd => Some(one.to_path_buf()),
            _ => None,
        };
        let turn = Turn::new();
        let mut running = tokio::task::spawn_blocking({
            let (turn, storage) = (Arc::clone(&turn), Arc::clone(self));
            move || {
                // It may have waited for a thread. A drive that went away since leaves its mount point on
                // the internal flash, where nothing may be written.
                if turn.given_up() || on_ssd && !storage.takes(only_reads) {
                    return None;
                }
                turn.progress();
                CURRENT.set(Some(Arc::clone(&turn)));
                let r = job(&turn);
                CURRENT.set(None);
                Some(r)
            }
        });
        let (caller, result) = oneshot::channel();
        let me = Arc::clone(self);
        // The work's owner. It goes on without the caller, so `held` comes free all the same.
        tokio::spawn(async move {
            let done = tokio::select! {
                biased;
                r = &mut running => Some(r.map_err(io::Error::other).and_then(|r| r.ok_or_else(stopped_answering))),
                () = me.stops_answering(&turn, only_reads), if on_ssd => None,
            };
            let stuck = done.is_none().then(|| me.gave_up(&turn));
            // Work that never started says nothing about its file.
            if !matches!(done, Some(Err(_))) {
                me.count_file(file, stuck.is_some());
            }
            drop(held);
            // A caller that was cancelled doesn't want it.
            drop(caller.send(done.unwrap_or_else(|| Err(stopped_answering()))));
            if let Some(bytes) = stuck {
                drop(running.await);
                me.ended(bytes);
            }
        });
        result.await.map_err(io::Error::other)?
    }

    /// Returns what the work holds in memory.
    fn gave_up(&self, turn: &Turn) -> u64 {
        turn.given_up.store(true, Relaxed);
        let charges = turn.allowance.get();
        let charged = charges.map_or(0, |(a, before)| a.used().saturating_sub(*before));
        let bytes = turn.bytes.load(Relaxed).saturating_add(charged);
        let mut g = self.given_up();
        g.jobs += 1;
        g.bytes = g.bytes.saturating_add(bytes);
        drop(g);
        // Failed from here on, so that the copy on internal storage becomes due.
        if self.ssd_passing() {
            self.publish_check(SsdState::Failing(SsdFailure::Stalled));
        }
        bytes
    }

    fn count_file(&self, file: Option<PathBuf>, given_up: bool) {
        let Some(file) = file else { return };
        let files = &mut self.given_up().files;
        if !given_up {
            files.remove(&file);
        } else if files.len() < MAX_FILES || files.contains_key(&file) {
            *files.entry(file).or_default() += 1;
        } else {
            files.clear();
        }
    }

    /// Work on the file at `path` was given up twice: a drive that answers otherwise can't read it. A
    /// new copy from core makes it good. Says so once for each time after that, so that the file is read
    /// again if core couldn't give it.
    pub(crate) fn keeps_failing(&self, path: &Path) -> bool {
        let mut g = self.given_up();
        let Some(n) = g.files.get_mut(path).filter(|n| **n > 1) else {
            return false;
        };
        *n = 1;
        true
    }

    fn ended(&self, bytes: u64) {
        let mut g = self.given_up();
        g.jobs -= 1;
        g.bytes = g.bytes.saturating_sub(bytes);
        drop(g);
        self.recheck();
    }

    pub(crate) fn given_up(&self) -> std::sync::MutexGuard<'_, GivenUp> {
        self.given_up.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What work that was given up still holds in memory.
    pub fn stuck_bytes(&self) -> u64 {
        self.given_up().bytes
    }

    /// Returns once work that runs now isn't worth waiting for: the drive is `stalled`, or fails its
    /// checks otherwise while the work goes on, or `turn` hasn't got on for too long.
    async fn stops_answering(&self, turn: &Turn, only_reads: bool) {
        let limit = self.check_limit();
        let mut state = self.subscribe();
        for round in 0u32.. {
            let stalled = state.wait_for(|s| *s == SsdState::Failing(SsdFailure::Stalled));
            if tokio::time::timeout(limit / ASK, stalled).await.is_ok()
                || !self.takes(only_reads)
                || turn.idle() >= limit * NO_PROGRESS
            {
                return;
            }
            if round % ASK == 0 {
                self.recheck();
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Weak;
    use std::sync::mpsc;

    use super::*;
    use crate::clock::Clock;
    use crate::conditions::Conditions;
    use crate::logs::LogProducer;
    use crate::paths::DataLayout;
    use crate::storage::{CHECK_LIMIT, MountTables, StorageTuning};

    /// An edge's storage whose SSD passes every check that is made.
    pub(crate) fn storage(root: &Path) -> Arc<Storage> {
        let (logs, _) = LogProducer::new("b".into(), Arc::default());
        let none = root.join("none");
        let s = Storage::new(
            DataLayout::new(root.join("var")),
            Some(root.join("ssd")),
            MountTables {
                host: none.clone(),
                own: none,
            },
            Conditions::new(logs),
            Clock::fixed(true),
        );
        s.tune(&StorageTuning {
            ssd_check: Some(Arc::new(|| Ok(()))),
            ..StorageTuning::default()
        });
        s.check_now();
        assert!(s.ssd_passing());
        s
    }

    fn stalled(s: &Storage) {
        s.publish_check(SsdState::Failing(SsdFailure::Stalled));
    }

    /// Work that ends once the returned sender is dropped, and what it holds.
    fn hanging(s: &Arc<Storage>, root: &Path) -> (mpsc::Sender<()>, Weak<()>, Hanging) {
        let (release, hung) = mpsc::channel::<()>();
        let held = Arc::new(());
        let (weak, s, file) = (Arc::downgrade(&held), Arc::clone(s), root.join("ssd/file"));
        let (began, begins) = oneshot::channel();
        let (took, moved) = mpsc::channel();
        let work = tokio::spawn(async move {
            let job = move |turn: &Turn| {
                turn.holds(7);
                began.send(()).unwrap();
                // Each message is a page the drive gave.
                while hung.recv().is_ok() {
                    got_on();
                    took.send(()).unwrap();
                }
            };
            s.on_disk(&[&file], held, job).await
        });
        (release, weak, Hanging { work, begins, moved })
    }

    struct Hanging {
        work: tokio::task::JoinHandle<io::Result<()>>,
        begins: oneshot::Receiver<()>,
        moved: mpsc::Receiver<()>,
    }

    /// Lets every other task run until it waits.
    async fn settle() {
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
    }

    /// Waits for the work's thread, which isn't on the manual clock.
    async fn ended(s: &Storage) {
        while s.given_up().jobs > 0 {
            std::thread::yield_now();
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_drive_passes_again_only_after_the_work_given_up_has_ended() {
        let d = tempfile::tempdir().unwrap();
        let s = storage(d.path());
        let (release, held, mut hanging) = hanging(&s, d.path());
        (&mut hanging.begins).await.unwrap();
        stalled(&s);
        let e = hanging.work.await.unwrap().unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert_eq!(held.strong_count(), 0, "free with the caller's error");
        assert_eq!(s.stuck_bytes(), 7);
        s.check_now();
        assert!(!s.ssd_passing(), "it may still write there");
        let refused = s.on_disk(&[&d.path().join("ssd/x")], (), |_| ()).await;
        assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::ResourceBusy);
        let internal = s.on_disk(&[&d.path().join("var/x")], (), |_| 1).await;
        assert_eq!(internal.unwrap(), 1);

        drop(release);
        ended(&s).await;
        s.check_now();
        assert!(s.ssd_passing());
    }

    #[tokio::test(start_paused = true)]
    async fn a_caller_that_is_cancelled_leaves_the_limit_in_place() {
        let d = tempfile::tempdir().unwrap();
        let s = storage(d.path());
        let (release, held, mut hanging) = hanging(&s, d.path());
        (&mut hanging.begins).await.unwrap();
        hanging.work.abort();
        assert!(hanging.work.await.unwrap_err().is_cancelled());
        settle().await;
        assert_eq!(held.strong_count(), 1, "the work still runs");
        stalled(&s);
        settle().await;
        assert_eq!(held.strong_count(), 0);
        s.check_now();
        assert!(!s.ssd_passing());
        drop(release);
        ended(&s).await;
        s.check_now();
        assert!(s.ssd_passing());
    }

    /// The checks pass all the time here, as on a file system that answers them from memory.
    #[tokio::test(start_paused = true)]
    async fn slow_work_goes_on_as_long_as_it_gets_on() {
        let d = tempfile::tempdir().unwrap();
        let s = storage(d.path());
        let (release, _held, mut hanging) = hanging(&s, d.path());
        (&mut hanging.begins).await.unwrap();
        let most = CHECK_LIMIT * NO_PROGRESS;
        // Twenty minutes in all, with a block every 100 s.
        for _ in 0..12 {
            for _ in 0..20 {
                tokio::time::advance(most / 24).await;
                settle().await;
            }
            assert!(!hanging.work.is_finished());
            release.send(()).unwrap();
            hanging.moved.recv().unwrap();
        }
        assert!(s.ssd_passing());
        for _ in 0..30 {
            tokio::time::advance(most / 24).await;
            settle().await;
        }
        let e = hanging.work.await.unwrap().unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(!s.ssd_passing(), "it counts as stalled");
    }
}
