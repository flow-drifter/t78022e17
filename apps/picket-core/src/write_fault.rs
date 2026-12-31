//! Why core can't write to its data directory: a read-only file system (the kernel's answer to a disk
//! error), a full disk, or I/O errors. Core goes on answering from what it has; a save says which of
//! them it is, and `GET /attention` says so while it lasts, as no alert can be stored then.

use std::io::{self, ErrorKind, Write as _};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwapOption;
use rusqlite::ErrorCode;

use crate::error::{CoreError, ExitError};
use crate::state::{AppState, SharedState};
use crate::store::StoreError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteFault {
    ReadOnly,
    Full,
    IoError,
}

impl WriteFault {
    /// The fault `e` comes from; none for a failed read. SQLite says "disk I/O error" on a read-only
    /// file system too: [`check`] tells them apart.
    pub fn of(e: &anyhow::Error) -> Option<WriteFault> {
        e.chain().find_map(|e| {
            // These name what they hold only as their own text.
            if let Some(e) = e.downcast_ref::<CoreError>() {
                return match e {
                    CoreError::Db(e) => WriteFault::of_sqlite(e),
                    CoreError::Other(e) => WriteFault::of(e),
                    _ => None,
                };
            }
            if let Some(StoreError::Io(e)) = e.downcast_ref() {
                return WriteFault::of_io(e);
            }
            let sqlite = e.downcast_ref().and_then(WriteFault::of_sqlite);
            sqlite.or_else(|| WriteFault::of_io(e.downcast_ref()?))
        })
    }

    fn of_sqlite(e: &rusqlite::Error) -> Option<WriteFault> {
        let rusqlite::Error::SqliteFailure(f, _) = e else {
            return None;
        };
        match f.code {
            ErrorCode::ReadOnly => Some(WriteFault::ReadOnly),
            ErrorCode::DiskFull => Some(WriteFault::Full),
            ErrorCode::SystemIoFailure => (!matches!(
                f.extended_code.get(),
                rusqlite::ffi::SQLITE_IOERR_READ | rusqlite::ffi::SQLITE_IOERR_SHORT_READ
            ))
            .then_some(WriteFault::IoError),
            _ => None,
        }
    }

    fn of_io(e: &io::Error) -> Option<WriteFault> {
        match e.kind() {
            ErrorKind::ReadOnlyFilesystem => Some(WriteFault::ReadOnly),
            ErrorKind::StorageFull | ErrorKind::QuotaExceeded => Some(WriteFault::Full),
            _ => (e.raw_os_error() == Some(rustix::io::Errno::IO.raw_os_error()))
                .then_some(WriteFault::IoError),
        }
    }

    /// What it is and what to do.
    pub fn message(self) -> &'static str {
        match self {
            WriteFault::ReadOnly => {
                "Core can't save: the file system holding core's data directory is read-only. Linux does that after a disk error. Check the host's log and the disk, then make the file system writable again."
            }
            WriteFault::Full => {
                "Core can't save: the disk holding core's data directory has no free space left. Free some or enlarge it, then try again."
            }
            WriteFault::IoError => {
                "Core can't save: the disk holding core's data directory reports I/O errors. Check the host's log and the disk, then try again."
            }
        }
    }
}

/// The fault the last [`check`] left.
#[derive(Debug, Default)]
pub struct Current {
    fault: ArcSwapOption<WriteFault>,
    /// One check at a time: they use the same file.
    checking: tokio::sync::Mutex<()>,
}

impl Current {
    pub fn get(&self) -> Option<WriteFault> {
        self.fault.load().as_deref().copied()
    }

    fn set(&self, now: Option<WriteFault>) {
        let before = self.fault.swap(now.map(Arc::new)).as_deref().copied();
        match now {
            Some(f) if before != now => tracing::error!(reason = ?f, "{}", f.message()),
            None if before.is_some() => tracing::info!("core can write to its data directory again"),
            _ => {}
        }
    }
}

/// Writes a file in the data directory and a page of `core.db`, and notes what keeps core from it.
/// Another error than these faults says nothing of the disk: it leaves the note as it was.
pub async fn check(s: &AppState) -> Option<WriteFault> {
    let _one = s.write_fault.checking.lock().await;
    let written = write(s).await;
    let fault = written.as_ref().err().and_then(WriteFault::of);
    if written.is_ok() || fault.is_some() {
        s.write_fault.set(fault);
    }
    fault
}

/// [`check`]s every minute, so that a fault shows without a save, and its end too. Not while writes
/// wait for the database: they come first, and a long one ahead of them is no fault.
pub(crate) fn spawn_watch(state: SharedState) {
    tokio::spawn(async move {
        let mut t = tokio::time::interval(Duration::from_secs(60));
        loop {
            tokio::select! {
                _ = state.shutdown.cancelled() => return,
                _ = t.tick() => {}
            }
            if state.db.pending_writes() == 0 {
                check(&state).await;
            }
        }
    });
}

/// The bytes a running core's check writes.
const CHECKED: usize = 4096;
/// Those tried after a start failed: SQLite takes 32 KiB for each database's WAL index as it opens it.
const NEEDED_TO_START: usize = 128 * 1024;

/// `e`, a failed start's error, with the reason core can't write to `dir` if it can't: SQLite says only
/// "disk I/O error". Not where another core has the directory (exit 75), or its files forbid a start (78).
pub fn name_start_failure(dir: &Path, mut e: ExitError) -> ExitError {
    if e.code == 1
        && let Err(why) = write_file(dir, NEEDED_TO_START)
        && let Some(f) = WriteFault::of_io(&why)
    {
        e.message = format!("{}\n{}", e.message, f.message());
    }
    e
}

async fn write(s: &AppState) -> anyhow::Result<()> {
    let dir = s.data_dir.clone();
    tokio::task::spawn_blocking(move || write_file(&dir, CHECKED)).await??;
    s.db.write(|c| {
        let tx = c.transaction()?;
        let version: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
        tx.pragma_update(None, "user_version", version)?;
        Ok(tx.commit()?)
    })
    .await
}

/// One name for every check: what a stopped core left of it is written over and removed.
fn write_file(dir: &Path, bytes: usize) -> io::Result<()> {
    let path = dir.join(".write-test");
    let mut f = std::fs::File::create(&path)?;
    let written = f.write_all(&vec![0; bytes]).and_then(|()| f.sync_all());
    written.and(std::fs::remove_file(&path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_left_behind_does_not_stop_the_next_check() {
        let d = tempfile::tempdir().unwrap();
        let left = d.path().join(".write-test");
        std::fs::write(&left, "left").unwrap();
        for _ in 0..2 {
            write_file(d.path(), CHECKED).unwrap();
            assert!(!left.exists());
        }
    }

    #[test]
    fn a_failed_start_names_the_disks_fault() {
        let d = tempfile::tempdir().unwrap();
        let named = |e: &ExitError| {
            let named = name_start_failure(d.path(), e.clone());
            assert_eq!(named.code, e.code);
            named.message
        };
        let failed = ExitError::failed("cannot open core.db: disk I/O error");
        assert_eq!(named(&failed), failed.message, "the disk takes the file");
        // A write to it ends as on a full disk.
        let full = || std::os::unix::fs::symlink("/dev/full", d.path().join(".write-test")).unwrap();
        full();
        let want = format!("{}\n{}", failed.message, WriteFault::Full.message());
        assert_eq!(named(&failed), want);
        full();
        let refused = ExitError::config("no marker");
        assert_eq!(named(&refused), refused.message);
    }

    /// The log says once that a fault began, or became another one, and once that it ended, however many
    /// checks and refused saves there were.
    #[test]
    fn a_fault_is_logged_when_it_changes() {
        let log = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        struct Out(Arc<std::sync::Mutex<Vec<u8>>>);
        impl io::Write for Out {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let to = Arc::clone(&log);
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || Out(Arc::clone(&to)))
            .finish();
        let current = Current::default();
        let full = Some(WriteFault::Full);
        let read_only = Some(WriteFault::ReadOnly);
        tracing::subscriber::with_default(subscriber, || {
            for now in [None, full, full, read_only, read_only, None, None, full] {
                current.set(now);
                assert_eq!(current.get(), now);
            }
        });
        let log = String::from_utf8(log.lock().unwrap().clone()).unwrap();
        let said: Vec<_> = log
            .lines()
            .map(|l| match l {
                l if l.contains(WriteFault::Full.message()) => "full",
                l if l.contains(WriteFault::ReadOnly.message()) => "read-only",
                l if l.contains("can write to its data directory again") => "again",
                l => l,
            })
            .collect();
        assert_eq!(said, ["full", "read-only", "again", "full"]);
    }

    #[test]
    fn each_cause_is_told_from_the_error() {
        let sqlite = |code| {
            let e = rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(code), None);
            WriteFault::of(&anyhow::Error::new(e).context("save"))
        };
        assert_eq!(sqlite(rusqlite::ffi::SQLITE_READONLY), Some(WriteFault::ReadOnly));
        assert_eq!(sqlite(rusqlite::ffi::SQLITE_FULL), Some(WriteFault::Full));
        assert_eq!(
            sqlite(rusqlite::ffi::SQLITE_IOERR_WRITE),
            Some(WriteFault::IoError)
        );
        assert_eq!(sqlite(rusqlite::ffi::SQLITE_IOERR_READ), None, "a read");
        assert_eq!(sqlite(rusqlite::ffi::SQLITE_CONSTRAINT), None);
        let os = |e: rustix::io::Errno| {
            WriteFault::of(&anyhow::Error::new(io::Error::from(e)).context("store the file"))
        };
        assert_eq!(os(rustix::io::Errno::ROFS), Some(WriteFault::ReadOnly));
        assert_eq!(os(rustix::io::Errno::NOSPC), Some(WriteFault::Full));
        assert_eq!(os(rustix::io::Errno::IO), Some(WriteFault::IoError));
        assert_eq!(os(rustix::io::Errno::NOENT), None);
        // Wrapped as the writers of the database, the feed stores and an upload's file do.
        let full = || io::Error::from(rustix::io::Errno::NOSPC);
        let core: CoreError = anyhow::Error::new(full()).into();
        let staged = crate::modules::download::client::HttpError::Staging("write".into(), full());
        for e in [core.into(), StoreError::Io(full()).into(), staged.into()] {
            assert_eq!(WriteFault::of(&e), Some(WriteFault::Full), "{e:?}");
        }
    }
}
