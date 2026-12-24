//! SQLite access (storage.md, core.md §3).
//!
//! Each database file has **one writer connection owned by a writer thread** (closures are sent
//! over a bounded channel and their results come back on a oneshot) plus a **small read pool**.
//! WAL lets readers run while the writer commits. Large writes go in chunks so other writers
//! interleave (≈ 50k rows per chunk).
//!
//! ```ignore
//! let n: i64 = db.read(|c| Ok(c.query_row("SELECT count(*) FROM edges", [], |r| r.get(0))?)).await?;
//! db.write(|c| { c.execute("DELETE FROM edge_pending", [])?; Ok(()) }).await?;
//! ```

pub mod evidence;
pub mod schema;

use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use rusqlite::Connection;
use tokio::sync::{Semaphore, mpsc, oneshot};

use crate::instance::DataDirLock;

/// Rows per chunk for large writes (core.md §3).
pub const CHUNK_ROWS: usize = 50_000;
/// Writer queue bound; senders wait when it is full.
pub const WRITE_QUEUE: usize = 1024;

/// The page size of a new `metrics.db`. Each small commit writes whole pages of several indexes to
/// the WAL, so small pages write far less than SQLite's default of 4 KiB
/// (`docs/benchmarks/log-and-metric-writes.md`).
const METRICS_PAGE_BYTES: u32 = 1024;
/// The WAL a commit leaves before it checkpoints, whatever page size a new file gets: SQLite's
/// default (1,000 pages) at 4 KiB pages. Counted in pages alone, small pages would checkpoint more
/// often, and each checkpoint writes the pages changed since the last one again.
const CHECKPOINT_BYTES: u32 = 4_096_000;

/// Sets the page size, which only an empty database takes and only before its journal mode is
/// set, and the checkpoint interval that goes with it.
fn set_page_size(conn: &Connection, bytes: u32) -> rusqlite::Result<()> {
    conn.execute_batch(&format!("PRAGMA page_size = {bytes};"))?;
    // A pragma that sets a value answers with it.
    conn.query_row(
        &format!("PRAGMA wal_autocheckpoint = {}", CHECKPOINT_BYTES / bytes.max(1)),
        [],
        |_| Ok(()),
    )
}

/// `PRAGMA synchronous` level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Synchronous {
    Full,
    Normal,
}

/// How a database file is opened.
#[derive(Clone, Debug)]
pub struct DbOptions {
    pub path: PathBuf,
    pub synchronous: Synchronous,
    /// Writer page cache in KiB (`cache_size = -N`).
    pub writer_cache_kib: i64,
    /// Each reader's page cache in KiB.
    pub reader_cache_kib: i64,
    pub readers: usize,
    pub busy_timeout: Duration,
    /// The WAL kept for reuse after it is reset (`journal_size_limit`), in bytes. Not a cap on
    /// its peak: a large transaction, or readers that keep a checkpoint from finishing, grow it
    /// past this; it shrinks back to it the next time the log restarts from its beginning.
    pub wal_keep_bytes: i64,
    /// The page size of a new file ([`set_page_size`]).
    pub page_bytes: u32,
}

impl DbOptions {
    /// `core.db`: WAL, `synchronous=FULL`, cache ≈ 32 MB, busy timeout 5 s (storage.md §2), and
    /// up to 64 MiB of WAL kept for reuse.
    pub fn core(data_dir: &Path) -> Self {
        Self {
            path: data_dir.join("core.db"),
            synchronous: Synchronous::Full,
            writer_cache_kib: 32 * 1024,
            reader_cache_kib: 8 * 1024,
            readers: 4,
            busy_timeout: Duration::from_secs(5),
            wal_keep_bytes: 64 * 1024 * 1024,
            page_bytes: 4096,
        }
    }

    /// `metrics.db`: WAL, `synchronous=NORMAL` (storage.md §2), and up to 16 MiB of WAL kept.
    pub fn metrics(data_dir: &Path) -> Self {
        Self {
            path: data_dir.join("metrics.db"),
            synchronous: Synchronous::Normal,
            writer_cache_kib: 8 * 1024,
            reader_cache_kib: 4 * 1024,
            readers: 2,
            busy_timeout: Duration::from_secs(5),
            wal_keep_bytes: 16 * 1024 * 1024,
            page_bytes: METRICS_PAGE_BYTES,
        }
    }
}

/// Opens a connection with core's pragmas. A new file gets its page size and `auto_vacuum =
/// INCREMENTAL` before anything else (they only take effect on an empty database; core never runs
/// a full `VACUUM`), then WAL, with [`DbOptions::wal_keep_bytes`] as its `journal_size_limit`.
pub fn open_connection(opts: &DbOptions, cache_kib: i64) -> Result<Connection> {
    let conn = Connection::open(&opts.path).with_context(|| format!("open {}", opts.path.display()))?;
    conn.busy_timeout(opts.busy_timeout)?;
    set_page_size(&conn, opts.page_bytes)?;
    let pages: i64 = conn.query_row("PRAGMA page_count", [], |r| r.get(0))?;
    if pages == 0 {
        conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL;")?;
    }
    let mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(anyhow!("{} refused WAL mode ({mode})", opts.path.display()));
    }
    let sync = match opts.synchronous {
        Synchronous::Full => "FULL",
        Synchronous::Normal => "NORMAL",
    };
    conn.execute_batch(&format!(
        "PRAGMA synchronous = {sync}; PRAGMA cache_size = -{cache_kib}; PRAGMA foreign_keys = OFF;"
    ))?;
    // A pragma that sets a value answers with it: read it, so the statement runs to its end.
    let _: i64 = conn.query_row(
        &format!("PRAGMA journal_size_limit = {}", opts.wal_keep_bytes.max(0)),
        [],
        |r| r.get(0),
    )?;
    Ok(conn)
}

/// Runs `PRAGMA incremental_vacuum(pages)` to its end and returns the pages it freed.
///
/// The pragma frees one page per step of its statement. `execute_batch` steps each statement
/// once, so it freed one page however many were asked for (#149); this steps it until it is
/// done. It frees nothing for `pages <= 0` (the pragma's own 0 would free every free page).
pub fn incremental_vacuum(c: &Connection, pages: i64) -> rusqlite::Result<i64> {
    if pages <= 0 {
        return Ok(0);
    }
    let before: i64 = c.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
    {
        let mut st = c.prepare(&format!("PRAGMA incremental_vacuum({pages})"))?;
        let mut rows = st.raw_query();
        while rows.next()?.is_some() {}
    }
    let after: i64 = c.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
    Ok(before - after)
}

/// What one WAL checkpoint did (`PRAGMA wal_checkpoint`'s answer).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Checkpoint {
    /// A reader or writer kept it from finishing: it is tried again at the next maintenance.
    pub busy: bool,
    /// Frames in the WAL.
    pub log_frames: i64,
    /// Frames copied into the database.
    pub checkpointed: i64,
    /// The WAL file's size just before and just after, read on the writer, so no write comes
    /// between the checkpoint and either measurement.
    pub wal_bytes_before: u64,
    pub wal_bytes_after: u64,
}

/// The size of a database file's WAL, 0 when there is none.
pub fn wal_bytes(db: &Path) -> u64 {
    let mut p = db.as_os_str().to_owned();
    p.push("-wal");
    std::fs::metadata(PathBuf::from(p)).map_or(0, |m| m.len())
}

type WriteJob = Box<dyn FnOnce(&mut Connection) + Send>;

struct Inner {
    path: PathBuf,
    opts: DbOptions,
    /// Declared before `writer`: the pool closes while the writer's thread, and the data
    /// directory's lock with it ([`Db::open_locked`]), is still there.
    readers: Mutex<Vec<Connection>>,
    reader_permits: Arc<Semaphore>,
    writer: mpsc::Sender<WriteJob>,
    /// Declared after `writer`, so it drops once the queue is closed.
    _writer_thread: WriterThread,
}

/// Joins the writer's thread when dropped: the last handle's drop returns only once the writer
/// connection is closed (and SQLite has removed the WAL) and the thread's share of the data
/// directory's lock is gone.
struct WriterThread(Option<std::thread::JoinHandle<()>>);

impl Drop for WriterThread {
    fn drop(&mut self) {
        if let Some(h) = self.0.take()
            // A job dropping the last handle runs on the writer itself.
            && h.thread().id() != std::thread::current().id()
        {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "jobs' panics are caught on the writer"
            )]
            let _ = h.join();
        }
    }
}

/// A database handle: cheap to clone, shared by every module.
#[derive(Clone)]
pub struct Db {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Db {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Db")
            .field("path", &self.inner.path)
            .finish_non_exhaustive()
    }
}

impl Db {
    /// Opens the writer (on its own thread) and the read pool. The file must already hold its
    /// schema at this binary's version ([`schema::check`]).
    pub fn open(opts: DbOptions) -> Result<Self> {
        Self::start(opts, None)
    }

    /// [`Db::open`], sharing the data directory's lock until the last connection is closed. A
    /// handle can outlive the state it was cloned from (a detached task, a read whose caller
    /// went away), and closing the last connection removes the WAL: the next start, which reads
    /// these files as soon as it has the lock, must not see that happen.
    pub fn open_locked(opts: DbOptions, lock: Arc<DataDirLock>) -> Result<Self> {
        Self::start(opts, Some(lock))
    }

    fn start(opts: DbOptions, lock: Option<Arc<DataDirLock>>) -> Result<Self> {
        let mut writer_conn = open_connection(&opts, opts.writer_cache_kib)?;
        // Acquire the write lock at BEGIN so read-then-write transactions wait on `busy_timeout`
        // instead of failing immediately with SQLITE_BUSY on an upgrade behind an auxiliary
        // IMMEDIATE connection (such as delivery trace attachment).
        writer_conn.set_transaction_behavior(rusqlite::TransactionBehavior::Immediate);
        let mut readers = Vec::with_capacity(opts.readers);
        for _ in 0..opts.readers.max(1) {
            readers.push(open_reader(&opts)?);
        }
        let (tx, mut rx) = mpsc::channel::<WriteJob>(WRITE_QUEUE);
        let name = format!(
            "db-writer-{}",
            opts.path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        );
        let writer_thread = std::thread::Builder::new()
            .name(name)
            .spawn(move || {
                // Dropped in reverse: the connection closes, then the lock goes. Held here and
                // not in `Inner`, since a job may drop the last handle on this thread.
                let _lock = lock;
                let mut writer_conn = writer_conn;
                while let Some(job) = rx.blocking_recv() {
                    // A panicking closure costs its caller an error (its oneshot is dropped),
                    // never the writer: an open transaction rolls back when it is dropped.
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "panic intentionally contained to protect worker loop"
                    )]
                    let _ = std::panic::catch_unwind(AssertUnwindSafe(|| job(&mut writer_conn)));
                }
            })
            .context("spawn db writer")?;
        let n = readers.len();
        Ok(Self {
            inner: Arc::new(Inner {
                path: opts.path.clone(),
                opts,
                readers: Mutex::new(readers),
                reader_permits: Arc::new(Semaphore::new(n)),
                writer: tx,
                _writer_thread: WriterThread(Some(writer_thread)),
            }),
        })
    }

    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    pub fn options(&self) -> &DbOptions {
        &self.inner.opts
    }

    /// Writes queued for the writer and not yet started (tests use it to order their steps).
    pub fn pending_writes(&self) -> usize {
        self.inner.writer.max_capacity() - self.inner.writer.capacity()
    }

    /// Queue a barrier so a test can submit writes before any of them can finish.
    #[cfg(test)]
    pub(crate) fn pause_writer(&self) -> std::sync::mpsc::Sender<()> {
        let (resume, gate) = std::sync::mpsc::channel();
        self.inner
            .writer
            .try_send(Box::new(move |_| gate.recv().unwrap_or_default()))
            .expect("test writer must accept the barrier");
        resume
    }

    /// Runs `f` on the writer connection and returns its result. Use a transaction inside `f`
    /// for multi-statement changes (`c.transaction()`).
    pub async fn write<T, E, F>(&self, f: F) -> Result<T, E>
    where
        F: FnOnce(&mut Connection) -> Result<T, E> + Send + 'static,
        T: Send + 'static,
        E: From<anyhow::Error> + Send + 'static,
    {
        self.enqueue_write(f).await?.await
    }

    /// Queues a writer job and returns its reply separately from queue admission.
    pub(crate) async fn enqueue_write<T, E, F>(&self, f: F) -> Result<impl Future<Output = Result<T, E>>, E>
    where
        F: FnOnce(&mut Connection) -> Result<T, E> + Send + 'static,
        T: Send + 'static,
        E: From<anyhow::Error> + Send + 'static,
    {
        let (tx, rx) = oneshot::channel();
        let job: WriteJob = Box::new(move |c| {
            let r = f(c);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort channel send; receiver may have dropped"
            )]
            let _ = tx.send(r);
        });
        self.inner
            .writer
            .send(job)
            .await
            .map_err(|_| E::from(anyhow!("database writer stopped")))?;
        Ok(async move {
            rx.await
                .map_err(|_| E::from(anyhow!("database write failed (panic)")))?
        })
    }

    /// Runs `f` on a pooled read connection, on a blocking thread.
    pub async fn read<T, E, F>(&self, f: F) -> Result<T, E>
    where
        F: FnOnce(&Connection) -> Result<T, E> + Send + 'static,
        T: Send + 'static,
        E: From<anyhow::Error> + Send + 'static,
    {
        let permit = self
            .inner
            .reader_permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| E::from(anyhow!("read pool closed")))?;
        let conn = self
            .inner
            .readers
            .lock()
            .map_err(|_| E::from(anyhow!("read pool poisoned")))?
            .pop();
        let conn = match conn {
            Some(c) => c,
            None => open_reader(&self.inner.opts)?,
        };
        let inner = self.inner.clone();
        tokio::task::spawn_blocking(move || {
            // The blocking work owns its slot even if its requesting future is cancelled.
            let _permit = permit;
            let r = f(&conn);
            if let Ok(mut pool) = inner.readers.lock() {
                pool.push(conn);
            }
            r
        })
        .await
        // A panic drops the connection; the next read refills an empty pool above.
        .map_err(|e| E::from(anyhow!("database read failed: {e}")))?
    }

    /// Opens a read-only connection outside the pool, for a stream that may take as long as its
    /// client.
    pub fn stream_reader(&self) -> Result<StreamReader> {
        let conn = Connection::open_with_flags(
            self.path(),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(Duration::from_secs(30))?;
        Ok(StreamReader {
            conn,
            _db: self.clone(),
        })
    }

    /// A truncating WAL checkpoint on the writer that never waits (#149): with a reader still on
    /// an older snapshot it copies what it can, answers `busy` and leaves the rest to the next
    /// try, instead of holding the writer for the busy timeout. When it finishes, the WAL file
    /// is truncated to zero bytes before it returns. (A restarting checkpoint only lets the next
    /// write that adds a frame start the log over, truncated to [`DbOptions::wal_keep_bytes`];
    /// an empty transaction adds none, so the WAL stayed at its peak until real work wrote.)
    pub async fn checkpoint(&self) -> Result<Checkpoint> {
        let wait = self.inner.opts.busy_timeout;
        let path = self.inner.path.clone();
        self.write(move |c| {
            let wal_bytes_before = wal_bytes(&path);
            c.busy_timeout(Duration::ZERO)?;
            let r = c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                Ok(Checkpoint {
                    busy: r.get::<_, i64>(0)? != 0,
                    log_frames: r.get(1)?,
                    checkpointed: r.get(2)?,
                    wal_bytes_before,
                    wal_bytes_after: 0,
                })
            });
            c.busy_timeout(wait)?;
            let mut r = r?;
            r.wal_bytes_after = wal_bytes(&path);
            Ok::<_, anyhow::Error>(r)
        })
        .await
    }

    /// Use the same writer probe for install confirmation and `/healthz`.
    pub(crate) async fn writer_ready(&self) -> bool {
        self.ping(Duration::from_secs(2)).await
    }

    /// True when the writer answers within `timeout`.
    pub async fn ping(&self, timeout: Duration) -> bool {
        let fut = self.write::<_, anyhow::Error, _>(|c| {
            c.query_row("SELECT 1", [], |r| r.get::<_, i64>(0))?;
            Ok(())
        });
        matches!(tokio::time::timeout(timeout, fut).await, Ok(Ok(())))
    }
}

/// A connection of its own ([`Db::stream_reader`]) with the handle it came from, dropped after
/// it: the database's writer, and the data directory's lock, outlast the stream.
pub struct StreamReader {
    conn: Connection,
    _db: Db,
}

impl std::ops::Deref for StreamReader {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        &self.conn
    }
}

pub(crate) fn open_reader(opts: &DbOptions) -> Result<Connection> {
    let c = open_connection(opts, opts.reader_cache_kib)?;
    c.execute_batch("PRAGMA query_only = 1;")?;
    Ok(c)
}

/// Converts any displayable error to anyhow (for `?` inside closures with `rusqlite` calls).
pub fn sql<T>(r: rusqlite::Result<T>) -> Result<T> {
    r.map_err(anyhow::Error::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> (tempfile::TempDir, Db) {
        let d = tempfile::tempdir().unwrap();
        let mut opts = DbOptions::core(d.path());
        opts.path = d.path().join("t.db");
        let db = Db::open(opts).unwrap();
        (d, db)
    }

    #[tokio::test]
    async fn write_then_read() {
        let (_d, db) = db();
        db.write(|c| {
            c.execute_batch("CREATE TABLE t(x INTEGER)")?;
            c.execute("INSERT INTO t VALUES (1)", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
        let n: i64 = db
            .read(|c| Ok::<_, anyhow::Error>(c.query_row("SELECT count(*) FROM t", [], |r| r.get(0))?))
            .await
            .unwrap();
        assert_eq!(n, 1);
        assert!(db.ping(Duration::from_secs(2)).await);
        // Readers can't write.
        let r: Result<(), anyhow::Error> = db
            .read(|c| {
                c.execute("INSERT INTO t VALUES (2)", [])?;
                Ok(())
            })
            .await;
        assert!(r.is_err());
    }

    /// A write whose caller went away can own the last handle, and then drops it on the writer's
    /// own thread, whose connection is still open: the lock stays with it.
    #[tokio::test]
    async fn a_write_that_drops_the_last_handle_keeps_the_lock() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().to_path_buf();
        let mut opts = DbOptions::core(&dir);
        opts.path = dir.join("t.db");
        let lock = Arc::new(crate::instance::lock_data_dir(&dir).unwrap());
        let db = Db::open_locked(opts, lock).unwrap();
        let (release, held) = std::sync::mpsc::channel::<()>();
        let (report, locked) = oneshot::channel();
        let last = db.clone();
        let reply = db
            .enqueue_write(move |_| {
                held.recv()?;
                assert_eq!(Arc::strong_count(&last.inner), 1, "the last handle");
                drop(last);
                report.send(crate::instance::lock_data_dir(&dir).is_err()).ok();
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        drop(reply);
        drop(db);
        release.send(()).unwrap();
        assert!(locked.await.unwrap(), "the writer's connection is still open");
    }

    #[tokio::test]
    async fn cancelled_read_keeps_its_slot_until_blocking_work_finishes() {
        let d = tempfile::tempdir().unwrap();
        let mut opts = DbOptions::core(d.path());
        opts.path = d.path().join("t.db");
        opts.readers = 1;
        let db = Db::open(opts).unwrap();
        let (started, ready) = tokio::sync::oneshot::channel();
        let (release, held) = std::sync::mpsc::channel();
        let worker = db.clone();
        let task = tokio::spawn(async move {
            worker
                .read(move |_| {
                    started.send(()).unwrap();
                    held.recv().unwrap();
                    Ok::<_, anyhow::Error>(())
                })
                .await
        });
        ready.await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(db.inner.reader_permits.available_permits(), 0);
        let next = db.read(|_| Ok::<_, anyhow::Error>(()));
        tokio::pin!(next);
        assert!(futures_util::poll!(next.as_mut()).is_pending());
        release.send(()).unwrap();
        next.await.unwrap();
        assert_eq!(db.inner.reader_permits.available_permits(), 1);
        assert_eq!(db.inner.readers.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn panicking_reader_is_replaced_on_the_next_read() {
        let d = tempfile::tempdir().unwrap();
        let mut opts = DbOptions::core(d.path());
        opts.path = d.path().join("t.db");
        opts.readers = 1;
        let db = Db::open(opts).unwrap();
        let r: Result<(), anyhow::Error> = db.read(|_| panic!("reader panic")).await;
        assert!(r.is_err());
        assert!(db.inner.readers.lock().unwrap().is_empty());
        let n: i64 = db
            .read(|c| Ok::<_, anyhow::Error>(c.query_row("SELECT 1", [], |r| r.get(0))?))
            .await
            .unwrap();
        assert_eq!(n, 1);
    }

    #[tokio::test]
    async fn pragmas() {
        let (_d, db) = db();
        let (av, sync, mode): (i64, i64, String) = db
            .write(|c| {
                Ok::<_, anyhow::Error>((
                    c.query_row("PRAGMA auto_vacuum", [], |r| r.get(0))?,
                    c.query_row("PRAGMA synchronous", [], |r| r.get(0))?,
                    c.query_row("PRAGMA journal_mode", [], |r| r.get(0))?,
                ))
            })
            .await
            .unwrap();
        assert_eq!(av, 2, "auto_vacuum = INCREMENTAL");
        assert_eq!(sync, 2, "synchronous = FULL");
        assert_eq!(mode, "wal");
    }

    /// The checkpoint interval is counted in pages: small pages keep SQLite's 4 MB of WAL.
    #[test]
    fn a_new_file_gets_its_page_size_and_checkpoint_interval() {
        let d = tempfile::tempdir().unwrap();
        for (opts, want) in [
            (DbOptions::core(d.path()), (4096, 1000)),
            (DbOptions::metrics(d.path()), (1024, 4000)),
        ] {
            let c = open_connection(&opts, 1024).unwrap();
            let get = |p: &str| c.query_row(p, [], |r| r.get::<_, i64>(0)).unwrap();
            assert_eq!((get("PRAGMA page_size"), get("PRAGMA wal_autocheckpoint")), want);
        }
    }

    /// #149: one call frees the batch it asks for, not the single page one step of the pragma
    /// frees (what `execute_batch` did).
    #[tokio::test]
    async fn incremental_vacuum_frees_the_whole_batch() {
        let (_d, db) = db();
        let (freed, before, after, limit): (i64, i64, i64, i64) = db
            .write(|c| {
                c.execute_batch(
                    "CREATE TABLE t(x TEXT);
                     WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 20000)
                     INSERT INTO t SELECT hex(randomblob(500)) FROM n;
                     DELETE FROM t;",
                )?;
                let before: i64 = c.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
                let freed = incremental_vacuum(c, 2000)?;
                let after: i64 = c.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
                let limit: i64 = c.query_row("PRAGMA journal_size_limit", [], |r| r.get(0))?;
                Ok::<_, anyhow::Error>((freed, before, after, limit))
            })
            .await
            .unwrap();
        assert!(before > 4000, "the delete left a freelist: {before}");
        assert_eq!(freed, 2000, "the whole batch, not one step");
        assert_eq!(after, before - 2000);
        assert_eq!(limit, 64 * 1024 * 1024, "the WAL kept for reuse");
    }

    /// #149: a checkpoint with a reader on an older snapshot answers `busy` at once instead of
    /// waiting out the writer's busy timeout (60 s here) for the reader, and leaves the WAL; once
    /// the reader is done it finishes and truncates the WAL itself, with nothing written after
    /// it.
    #[tokio::test]
    async fn checkpoints_defer_to_readers_and_truncate_the_wal() {
        let d = tempfile::tempdir().unwrap();
        let mut opts = DbOptions::core(d.path());
        opts.path = d.path().join("t.db");
        opts.busy_timeout = Duration::from_secs(60);
        opts.wal_keep_bytes = 64 * 1024;
        let db = Db::open(opts.clone()).unwrap();
        db.write(|c| {
            c.execute_batch(
                "CREATE TABLE t(x TEXT); INSERT INTO t VALUES ('a');
                 PRAGMA wal_autocheckpoint = 0;",
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
        // A reader holds a snapshot while the writer grows the WAL well past what is kept.
        let reader = open_connection(&opts, 1024).unwrap();
        reader.execute_batch("BEGIN").unwrap();
        let _: i64 = reader
            .query_row("SELECT count(*) FROM t", [], |r| r.get(0))
            .unwrap();
        db.write(|c| {
            c.execute_batch(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 5000)
                 INSERT INTO t SELECT hex(randomblob(200)) FROM n;",
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
        let grown = wal_bytes(&opts.path);
        assert!(grown > 1024 * 1024, "{grown}");
        let started = std::time::Instant::now();
        let busy = db.checkpoint().await.unwrap();
        assert!(busy.busy, "{busy:?}");
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "it didn't wait out the 60 s busy timeout for the reader: {:?}",
            started.elapsed()
        );
        assert_eq!(wal_bytes(&opts.path), grown, "a busy checkpoint leaves the WAL");
        assert_eq!((busy.wal_bytes_before, busy.wal_bytes_after), (grown, grown));
        reader.execute_batch("COMMIT").unwrap();
        drop(reader);
        let done = db.checkpoint().await.unwrap();
        assert!(!done.busy && done.checkpointed == done.log_frames, "{done:?}");
        assert_eq!(
            wal_bytes(&opts.path),
            0,
            "the checkpoint itself truncated the WAL"
        );
        assert_eq!((done.wal_bytes_before, done.wal_bytes_after), (grown, 0));
        let n: i64 = db
            .read(|c| Ok::<_, anyhow::Error>(c.query_row("SELECT count(*) FROM t", [], |r| r.get(0))?))
            .await
            .unwrap();
        assert_eq!(n, 5001, "every frame reached the database first");
    }

    #[tokio::test]
    async fn panicking_writer_closure_does_not_kill_writer() {
        let (_d, db) = db();
        let r: Result<(), anyhow::Error> = db.write(|_| panic!("boom")).await;
        assert!(r.is_err());
        assert!(db.ping(Duration::from_secs(2)).await);
    }

    #[tokio::test]
    async fn writer_read_then_write_transaction_waits_for_auxiliary_immediate_lock() {
        let d = tempfile::tempdir().unwrap();
        let mut opts = DbOptions::core(d.path());
        opts.path = d.path().join("t.db");
        let db = Db::open(opts.clone()).unwrap();
        db.write(|c| {
            c.execute_batch(
                "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT); INSERT INTO t VALUES (1, 'a');",
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let aux_path = opts.path.clone();
        let holder = std::thread::spawn(move || {
            let mut aux =
                rusqlite::Connection::open_with_flags(&aux_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
                    .unwrap();
            let tx = aux
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .unwrap();
            locked_tx.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            drop(tx);
        });
        locked_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        let db2 = db.clone();
        let writer = tokio::spawn(async move {
            db2.write(|c| {
                let tx = c.transaction()?;
                let cur: String = tx.query_row("SELECT v FROM t WHERE id = 1", [], |r| r.get(0))?;
                assert_eq!(cur, "a");
                tx.execute("UPDATE t SET v = 'b' WHERE id = 1", [])?;
                tx.commit()?;
                Ok::<_, anyhow::Error>(())
            })
            .await
        });

        // Let the writer start its transaction while the auxiliary connection holds the lock.
        tokio::time::sleep(Duration::from_millis(50)).await;
        release_tx.send(()).unwrap();
        holder.join().unwrap();
        writer.await.unwrap().unwrap();

        let got: String = db
            .read(|c| Ok::<_, anyhow::Error>(c.query_row("SELECT v FROM t WHERE id = 1", [], |r| r.get(0))?))
            .await
            .unwrap();
        assert_eq!(got, "b");
    }
}
