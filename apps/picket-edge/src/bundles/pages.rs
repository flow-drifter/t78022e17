//! Reading page files: cold shard bases and verdict-set bases stay on the SSD and are read one 4 KiB page
//! at a time: open, `pread`, close, in the caller's blocking thread. The edge keeps no file open
//! between reads (edge-unifi.md §1 "Never hold the drive") and has no page cache of its own.
//!
//! Page files are registered by id (their BLAKE3) with their path and owner (a bundle or a
//! lookup provider, for the `cold.page_reads` metric and the `page_file_refetched` event). A
//! read of an unregistered file, a file being fetched again, or a file that isn't there fails:
//! the caller marks the lookup unchecked, and the name is refused.
//!
//! The error kind says which (#120): only a file that is registered and readable but **gone or
//! cut short on disk** fails with `NotFound` / `UnexpectedEof`, which the readers turn into
//! `PageError::Missing` and the edge answers by fetching the file again. A file that isn't
//! registered, or is held back while it is fetched again, fails with another kind: nothing is
//! fetched for those.

use std::collections::{HashMap, HashSet};
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering::{AcqRel, Acquire, Relaxed};

use arc_swap::ArcSwap;

use picket_bundle::page::{PAGE_SIZE, PageReader};

use crate::metrics::Metrics;
use std::sync::PoisonError;

/// Whose page file it is.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Owner {
    Bundle(Arc<str>),
    Provider(Arc<str>),
}

#[derive(Clone, Debug)]
pub struct PageFile {
    pub path: PathBuf,
    pub owner: Owner,
    /// The file's length when it was registered (verified then): the most a refetch downloads.
    pub size: u64,
    /// Being deleted and fetched again: reads fail until it is back.
    pub refetching: bool,
}

/// Wraps a page file read (tests: a slow or failing drive). The call runs in the reader's
/// blocking thread, in place of the read.
#[cfg(feature = "testkit")]
pub type ReadHook = Arc<
    dyn Fn(&std::path::Path, &mut dyn FnMut() -> std::io::Result<()>) -> std::io::Result<()> + Send + Sync,
>;

/// The edge's page reader.
pub struct FilePages {
    files: ArcSwap<HashMap<String, PageFile>>,
    write: std::sync::Mutex<()>,
    installs: std::sync::Mutex<HashMap<PathBuf, std::sync::Weak<tokio::sync::Mutex<()>>>>,
    metrics: Arc<Metrics>,
    #[cfg(feature = "testkit")]
    hook: arc_swap::ArcSwapOption<ReadHook>,
}

/// Most page files registered (README §2 Bounded: 256 cold shards per bundle, a few bundles,
/// one per verdict set, and a previous head's during moves).
pub const MAX_FILES: usize = 16_384;

impl FilePages {
    pub fn new(metrics: Arc<Metrics>) -> Arc<Self> {
        Arc::new(Self {
            files: ArcSwap::from_pointee(HashMap::new()),
            write: std::sync::Mutex::new(()),
            installs: Default::default(),
            metrics,
            #[cfg(feature = "testkit")]
            hook: arc_swap::ArcSwapOption::empty(),
        })
    }

    /// Serialize verification, replacement and disk accounting for the file at `path`. A repair that
    /// hangs on the SSD doesn't hold up the same file on internal storage.
    /// Only currently held or waiting installations keep their locks alive.
    pub(super) async fn lock_install(&self, path: &std::path::Path) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = {
            let mut installs = self.installs.lock().unwrap_or_else(PoisonError::into_inner);
            installs.retain(|_, lock| lock.strong_count() > 0);
            let slot = installs.entry(path.to_owned()).or_default();
            match slot.upgrade() {
                Some(lock) => lock,
                None => {
                    let lock = Arc::new(tokio::sync::Mutex::new(()));
                    *slot = Arc::downgrade(&lock);
                    lock
                }
            }
        };
        lock.lock_owned().await
    }

    /// Installs (or removes) a wrapper around every read (tests).
    #[cfg(feature = "testkit")]
    pub fn set_read_hook(&self, hook: Option<ReadHook>) {
        self.hook.store(hook.map(Arc::new));
    }

    fn update(&self, f: impl FnOnce(&mut HashMap<String, PageFile>)) {
        let _g = self.write.lock().unwrap_or_else(PoisonError::into_inner);
        let mut next = HashMap::clone(&self.files.load());
        f(&mut next);
        self.files.store(Arc::new(next));
    }

    /// Registers page file `id` at `path`. `size` is the length its manifest gives, when one
    /// does; without it the length on disk is taken, of a file hashed just before (a file found
    /// on the fast path of an earlier check may have been cut short since, and a refetch capped
    /// at that length could never bring the whole file back).
    pub fn register(&self, id: &str, path: PathBuf, owner: Owner, size: Option<u64>) {
        let size = size.unwrap_or_else(|| std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0));
        self.update(|m| {
            if m.len() >= MAX_FILES && !m.contains_key(id) {
                return;
            }
            m.insert(
                id.to_owned(),
                PageFile {
                    path,
                    owner,
                    size,
                    refetching: false,
                },
            );
        });
    }

    /// The files under `from` are read under `to` from now on.
    pub fn moved(&self, from: &std::path::Path, to: &std::path::Path) {
        self.update(|m| {
            for f in m.values_mut() {
                if let Ok(rest) = f.path.strip_prefix(from) {
                    f.path = to.join(rest);
                }
            }
        });
    }

    /// Forgets every file not in `keep`.
    pub fn retain(&self, keep: &dyn Fn(&str) -> bool) {
        self.update(|m| m.retain(|k, _| keep(k)));
    }

    /// Forgets every file of `owner` but those `keep` names.
    pub fn forget_owner(&self, owner: &Owner, keep: &dyn Fn(&str) -> bool) {
        self.update(|m| m.retain(|id, f| f.owner != *owner || keep(id)));
    }

    /// Marks a file as being fetched again (reads fail meanwhile); returns its entry when it was
    /// registered at `path` and not already being fetched.
    pub fn begin_refetch(&self, id: &str, path: &std::path::Path) -> Option<PageFile> {
        let mut out = None;
        self.update(|m| {
            if let Some(f) = m.get_mut(id)
                && !f.refetching
                && f.path == path
            {
                f.refetching = true;
                out = Some(f.clone());
            }
        });
        out
    }

    /// Ends a refetch: reads go to the file again.
    pub fn end_refetch(&self, id: &str) {
        self.update(|m| {
            if let Some(f) = m.get_mut(id) {
                f.refetching = false;
            }
        });
    }

    pub fn get(&self, id: &str) -> Option<PageFile> {
        self.files.load().get(id).cloned()
    }
}

impl PageReader for FilePages {
    fn read_page(&self, file: &str, file_page: u64, buf: &mut [u8; PAGE_SIZE]) -> std::io::Result<()> {
        let files = self.files.load();
        // Not `NotFound`: only a file gone from the disk is fetched again (module docs).
        let f = files
            .get(file)
            .ok_or_else(|| std::io::Error::other("page file not held"))?;
        if f.refetching {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ResourceBusy,
                "page file being fetched again",
            ));
        }
        if let Owner::Bundle(b) = &f.owner {
            self.metrics.cold.get(b).page_reads.fetch_add(1, Relaxed);
        }
        let offset = file_page
            .checked_mul(PAGE_SIZE as u64)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "page out of range"))?;
        // Opened for this read and closed after it (edge-unifi.md §1).
        let mut read = || {
            let fh = std::fs::File::open(&f.path)?;
            fh.read_exact_at(buf, offset)?;
            crate::ssd_jobs::got_on();
            Ok(())
        };
        #[cfg(feature = "testkit")]
        if let Some(hook) = &*self.hook.load() {
            return hook(&f.path, &mut read);
        }
        read()
    }
}

/// What a gated read came to.
#[derive(Debug, PartialEq, Eq)]
pub enum Gated<T> {
    Done(T),
    /// It didn't finish in time. The read goes on in its thread and keeps its slot until the
    /// kernel returns.
    Slow,
    /// No slot came free in time (or reads of a stalled drive hold every slot): nothing started.
    Busy,
    /// The read's thread panicked.
    Failed,
}

/// Bounds page reads (#120): each runs in a blocking thread, at most `slots` at once, and its
/// caller waits a bounded time for it. A read can't be cancelled once the kernel has it, so one
/// that outlives its caller keeps its slot. While every slot is taken and one of those reads
/// has gone on for [`STALL_FLOOR`] since its caller left, the drive is taken to have stopped
/// answering, and a new caller is turned away at once rather than made to wait for it. A read
/// that only just ran over its caller's time doesn't count: callers still wait their own time
/// for a slot then.
pub struct ReadGate {
    slots: Arc<tokio::sync::Semaphore>,
    size: usize,
    /// Reads still running whose caller gave up, by the read's number, with when it did.
    abandoned: Arc<std::sync::Mutex<HashMap<u64, std::time::Instant>>>,
    next: std::sync::atomic::AtomicU64,
    floor: std::time::Duration,
}

/// How long a read must have run on after its caller gave up before the gate takes the drive
/// to be stalled.
pub const STALL_FLOOR: std::time::Duration = std::time::Duration::from_secs(1);

const RUNNING: u8 = 0;
const FINISHED: u8 = 1;
const ABANDONED: u8 = 2;

/// A read in its blocking thread. Dropped when the read returns or panics (or never starts):
/// the slot comes back, and a read its caller gave up on is no longer counted as abandoned.
struct InFlight {
    id: u64,
    state: Arc<std::sync::atomic::AtomicU8>,
    abandoned: Arc<std::sync::Mutex<HashMap<u64, std::time::Instant>>>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl Drop for InFlight {
    fn drop(&mut self) {
        // The caller's side of this exchange stores `ABANDONED` after it recorded the read, so
        // a read that finds it has its entry to remove.
        if self
            .state
            .compare_exchange(RUNNING, FINISHED, AcqRel, Acquire)
            .is_err()
        {
            self.abandoned
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&self.id);
        }
    }
}

impl ReadGate {
    pub fn new(slots: usize) -> Arc<Self> {
        Self::with_floor(slots, STALL_FLOOR)
    }

    /// A gate that takes the drive to be stalled once a read ran on for `floor` after its
    /// caller gave up ([`STALL_FLOOR`]; tests shorten it).
    pub fn with_floor(slots: usize, floor: std::time::Duration) -> Arc<Self> {
        Arc::new(Self {
            slots: Arc::new(tokio::sync::Semaphore::new(slots)),
            size: slots,
            abandoned: Arc::default(),
            next: std::sync::atomic::AtomicU64::new(0),
            floor,
        })
    }

    /// Reads running now (their callers waiting or gone).
    pub fn in_flight(&self) -> usize {
        self.size.saturating_sub(self.slots.available_permits())
    }

    /// True when a read has run on for the floor since its caller gave up.
    fn stalled(&self) -> bool {
        self.abandoned
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .any(|at| at.elapsed() >= self.floor)
    }

    /// Runs `f` in a blocking thread, waiting at most `budget` for a slot and its result.
    pub async fn run<T: Send + 'static>(
        &self,
        budget: std::time::Duration,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> Gated<T> {
        let deadline = tokio::time::Instant::now() + budget;
        let permit = match Arc::clone(&self.slots).try_acquire_owned() {
            Ok(p) => p,
            Err(_) if self.stalled() => return Gated::Busy,
            Err(_) => {
                match tokio::time::timeout_at(deadline, Arc::clone(&self.slots).acquire_owned()).await {
                    Ok(Ok(p)) => p,
                    _ => return Gated::Busy,
                }
            }
        };
        let id = self.next.fetch_add(1, Relaxed);
        let state = Arc::new(std::sync::atomic::AtomicU8::new(RUNNING));
        let read = InFlight {
            id,
            state: Arc::clone(&state),
            abandoned: Arc::clone(&self.abandoned),
            _permit: permit,
        };
        // semgrep-ok: its caller waits a bounded time (ReadGate)
        let mut job = tokio::task::spawn_blocking(move || {
            let _read = read;
            f()
        });
        match tokio::time::timeout_at(deadline, &mut job).await {
            Ok(Ok(v)) => Gated::Done(v),
            Ok(Err(_)) => Gated::Failed,
            Err(_) => {
                // Recorded before the state changes hands, so the read's removal never comes
                // first.
                let lock = || self.abandoned.lock().unwrap_or_else(PoisonError::into_inner);
                lock().insert(id, std::time::Instant::now());
                if state
                    .compare_exchange(RUNNING, ABANDONED, AcqRel, Acquire)
                    .is_err()
                {
                    // It ended just now.
                    lock().remove(&id);
                }
                Gated::Slow
            }
        }
    }
}

/// Requests to fetch a page file again, one per file at a time (#120): a request for a file
/// already queued or being handled is dropped, so the reads that fail while a file is bad ask
/// once. One that failed before the file was back may still ask after it: that request finds an
/// intact file, which isn't called bad before a second look.
pub struct RefetchQueue {
    tx: tokio::sync::mpsc::Sender<String>,
    pending: std::sync::Mutex<PendingRefetches>,
}

#[derive(Default)]
struct PendingRefetches {
    files: HashSet<String>,
    // A subset of files, retained until completion across sleeping, queued and active retries.
    automatic: HashSet<String>,
}

/// Most files waiting to be fetched again.
pub const MAX_REFETCH_QUEUE: usize = 64;

impl RefetchQueue {
    pub fn new() -> (Arc<Self>, tokio::sync::mpsc::Receiver<String>) {
        let (tx, rx) = tokio::sync::mpsc::channel(MAX_REFETCH_QUEUE);
        (
            Arc::new(Self {
                tx,
                pending: Default::default(),
            }),
            rx,
        )
    }

    /// Asks for page file `id` to be fetched again. Never blocks: with the queue full the
    /// request is dropped, and the next failing read asks again.
    pub fn request(&self, id: &str) {
        let mut g = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if g.files.len() >= MAX_REFETCH_QUEUE || !g.files.insert(id.to_owned()) {
            return;
        }
        if self.tx.try_send(id.to_owned()).is_err() {
            g.files.remove(id);
        }
    }

    /// Keep at most half of all slots for automatic retries, leaving room for new failures.
    pub(super) fn reserve_retry(&self, id: &str) -> bool {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if pending.automatic.contains(id) {
            return true;
        }
        if pending.automatic.len() >= MAX_REFETCH_QUEUE / 2 || !pending.files.contains(id) {
            return false;
        }
        pending.automatic.insert(id.to_owned())
    }

    /// Requeue a failed request while retaining its slot throughout the backoff.
    pub(super) async fn retry(&self, id: String) {
        if let Err(closed) = self.tx.send(id).await {
            self.done(&closed.0);
        }
    }

    /// The request for `id` was handled: a later failing read may ask again.
    pub fn done(&self, id: &str) {
        let mut g = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        g.automatic.remove(id);
        g.files.remove(id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_pending_retry_keeps_its_slot_at_capacity() {
        let (queue, mut rx) = RefetchQueue::new();
        for i in 0..MAX_REFETCH_QUEUE {
            queue.request(&i.to_string());
        }
        let id = rx.recv().await.unwrap();
        // A failed read after backoff cannot lose its reserved slot to a fresh request.
        queue.request("new");
        assert!(queue.reserve_retry(&id));
        queue.retry(id.clone()).await;
        queue.request(&id);
        for _ in 1..MAX_REFETCH_QUEUE {
            let next = rx.try_recv().unwrap();
            assert_ne!(next, id);
            assert_ne!(next, "new");
            queue.done(&next);
        }
        assert_eq!(rx.try_recv().unwrap(), id);
        assert!(rx.try_recv().is_err());
        queue.done(&id);
        queue.request("new");
        assert_eq!(rx.try_recv().unwrap(), "new");
    }

    #[tokio::test]
    async fn queued_and_running_retries_still_count_toward_the_retry_limit() {
        let (queue, mut rx) = RefetchQueue::new();
        let limit = MAX_REFETCH_QUEUE / 2;
        for i in 0..=limit {
            queue.request(&i.to_string());
        }
        // The timers all expire before the worker can finish the other requests.
        for _ in 0..limit {
            let id = rx.try_recv().unwrap();
            assert!(queue.reserve_retry(&id));
            queue.retry(id).await;
        }
        let overflow = rx.try_recv().unwrap();
        assert!(
            !queue.reserve_retry(&overflow),
            "queued retries still own their slots"
        );
        let running = rx.try_recv().unwrap();
        assert!(
            queue.reserve_retry(&running),
            "the same retry reuses its reservation"
        );
        assert!(
            !queue.reserve_retry(&overflow),
            "dequeueing a retry must not release its slot"
        );
        queue.done(&running);
        assert!(
            queue.reserve_retry(&overflow),
            "a completed repair frees its slot"
        );
    }

    #[tokio::test]
    async fn refetch_requests_for_one_file_collapse_until_it_is_handled() {
        let (q, mut rx) = RefetchQueue::new();
        for _ in 0..10 {
            q.request("a");
        }
        q.request("b");
        assert_eq!(rx.recv().await.as_deref(), Some("a"));
        // Still being handled: reads failing meanwhile don't queue another.
        q.request("a");
        assert_eq!(rx.recv().await.as_deref(), Some("b"));
        assert!(rx.try_recv().is_err());
        q.done("a");
        q.request("a");
        assert_eq!(rx.recv().await.as_deref(), Some("a"));
    }

    /// A read that never returns until `open` is sent to.
    fn held(rx: &Arc<std::sync::Mutex<std::sync::mpsc::Receiver<()>>>) -> impl FnOnce() + Send + 'static {
        let rx = Arc::clone(rx);
        move || {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test synchronization channel where peer may already have exited"
            )]
            let _ = rx.lock().unwrap_or_else(PoisonError::into_inner).recv();
        }
    }

    async fn drained(gate: &ReadGate) {
        for _ in 0..2000 {
            if gate.in_flight() == 0 {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        panic!("{} reads still in flight", gate.in_flight());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_read_that_only_just_ran_over_turns_no_caller_away() {
        use std::time::Duration;
        // The floor is far off: reads their callers gave up on are no sign of a stalled drive yet.
        let gate = ReadGate::with_floor(2, Duration::from_secs(3600));
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let rx = Arc::new(std::sync::Mutex::new(rx));
        for _ in 0..2 {
            assert_eq!(gate.run(Duration::from_millis(20), held(&rx)).await, Gated::Slow);
        }
        assert_eq!(gate.in_flight(), 2);
        assert!(!gate.stalled());
        // A caller with time to wait gets a slot once a read ends, and runs.
        let g2 = Arc::clone(&gate);
        let waiter = tokio::spawn(async move { g2.run(Duration::from_secs(3600), || 5).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!waiter.is_finished(), "it waits for a slot");
        drop(tx);
        assert_eq!(waiter.await.unwrap(), Gated::Done(5));
        drained(&gate).await;
        assert!(!gate.stalled());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reads_abandoned_past_the_floor_turn_callers_away_without_a_thread() {
        use std::time::Duration;
        let gate = ReadGate::with_floor(2, Duration::ZERO);
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let rx = Arc::new(std::sync::Mutex::new(rx));
        for _ in 0..2 {
            assert_eq!(gate.run(Duration::from_millis(20), held(&rx)).await, Gated::Slow);
        }
        assert!(gate.stalled());
        // However long the caller could wait, it is turned away, and its read never starts.
        let started = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        for _ in 0..50 {
            let st = Arc::clone(&started);
            let out = gate
                .run(Duration::from_secs(3600), move || {
                    st.fetch_add(1, Relaxed);
                })
                .await;
            assert_eq!(out, Gated::Busy);
        }
        assert_eq!(started.load(Relaxed), 0);
        assert_eq!(gate.in_flight(), 2);
        // The drive answers again: the slots come back, nothing counts as abandoned.
        drop(tx);
        drained(&gate).await;
        assert!(!gate.stalled());
        assert_eq!(gate.run(Duration::from_secs(3600), || 3).await, Gated::Done(3));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_abandoned_read_that_panics_gives_its_slot_back_and_is_forgotten() {
        use std::time::Duration;
        let gate = ReadGate::with_floor(1, Duration::ZERO);
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let out = gate
            .run(Duration::from_millis(20), move || {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "test synchronization channel where peer may already have exited"
                )]
                let _ = rx.recv();
                panic!("a read that fails after its caller left");
            })
            .await;
        assert_eq!(out, Gated::Slow);
        assert!(gate.stalled());
        drop(tx);
        drained(&gate).await;
        assert!(!gate.stalled());
        assert_eq!(gate.run(Duration::from_secs(3600), || 1).await, Gated::Done(1));
        // A read that panics while its caller waits: failed, and its slot is back.
        let out: Gated<()> = gate
            .run(Duration::from_secs(3600), || panic!("a failing read"))
            .await;
        assert_eq!(out, Gated::Failed);
        drained(&gate).await;
    }

    #[test]
    fn reads_registered_files_and_counts_per_bundle() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("f");
        let mut data = vec![0u8; PAGE_SIZE * 2];
        data[PAGE_SIZE] = 7;
        std::fs::write(&p, &data).unwrap();
        let m = Metrics::new();
        let pages = FilePages::new(Arc::clone(&m));
        let mut buf = [0u8; PAGE_SIZE];
        use picket_bundle::page::PageError;
        let kind = |r: std::io::Result<()>| PageError::from_read(&r.unwrap_err());
        // Not registered: nothing to fetch again.
        assert!(matches!(
            kind(pages.read_page("f", 1, &mut buf)),
            PageError::Io(_)
        ));
        pages.register("f", p.clone(), Owner::Bundle("b".into()), None);
        assert_eq!(pages.get("f").unwrap().size, (PAGE_SIZE * 2) as u64);
        // The manifest's length wins over what is on disk now.
        pages.register(
            "f",
            p.clone(),
            Owner::Bundle("b".into()),
            Some(3 * PAGE_SIZE as u64),
        );
        assert_eq!(pages.get("f").unwrap().size, (PAGE_SIZE * 3) as u64);
        pages.register("f", p.clone(), Owner::Bundle("b".into()), None);
        pages.read_page("f", 1, &mut buf).unwrap();
        assert_eq!(buf[0], 7);
        // Past the end (a file cut short), and a file gone from the disk: missing.
        assert_eq!(kind(pages.read_page("f", 2, &mut buf)), PageError::Missing);
        assert_eq!(m.cold.get("b").page_reads.load(Relaxed), 2);
        assert!(pages.begin_refetch("f", &p).is_some());
        assert!(pages.begin_refetch("f", &p).is_none(), "one refetch at a time");
        // Held back while it is fetched again: not missing.
        assert!(matches!(
            kind(pages.read_page("f", 1, &mut buf)),
            PageError::Io(_)
        ));
        pages.end_refetch("f");
        assert!(pages.read_page("f", 1, &mut buf).is_ok());
        std::fs::remove_file(&p).unwrap();
        assert_eq!(kind(pages.read_page("f", 1, &mut buf)), PageError::Missing);
        // A drive's own error stays an I/O error.
        std::fs::write(&p, &data).unwrap();
        pages.set_read_hook(Some(Arc::new(|_, _| Err(std::io::Error::from_raw_os_error(5)))));
        assert!(matches!(
            kind(pages.read_page("f", 1, &mut buf)),
            PageError::OsIo(5)
        ));
        pages.set_read_hook(None);
        assert!(pages.read_page("f", 1, &mut buf).is_ok());
    }
}
