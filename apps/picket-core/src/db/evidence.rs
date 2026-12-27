//! The committed state of a database file, decided without opening the file itself (the start
//! checks, [`super::schema::check`]).
//!
//! Opening a file with SQLite is not a neutral read. A read-write connection rolls back a hot
//! journal and checkpoints and removes the WAL when it closes; one opened on a file of zero pages
//! deletes the WAL beside it, committed rows and all; a read-only connection creates a WAL and a
//! 32 KiB SHM beside a WAL-mode file, and can't read a file with a hot journal at all
//! (`SQLITE_READONLY_ROLLBACK`). And what a crash left is SQLite's to interpret (a journal whose
//! super-journal is gone belongs to a committed transaction; a database of no pages before the
//! transaction rolls back to nothing; later journal segments inherit the first one's sizes; the
//! WAL's page size governs). So:
//!
//! - **Nothing beside the file** (no WAL or journal with content): the committed state is the
//!   main file. Its header gives the version; it must hold a complete first page. 100 bytes are
//!   read, nothing else.
//! - **A missing or empty main file with a WAL or journal holding content**: ambiguous, refused
//!   before anything opens it (SQLite would delete that WAL).
//! - **A WAL or journal with content beside it** (what a crash leaves): bundled SQLite itself
//!   recovers stand-ins in a private directory ([`recovered`]) and reports the version. The
//!   originals are never opened by SQLite, and nothing is written beside them.

use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// The first bytes of every SQLite database file.
pub const SQLITE_HEADER: &[u8; 16] = b"SQLite format 3\0";

/// The size of a database file's header.
pub const HEADER_LEN: u64 = 100;

/// SQLite's largest page: the stand-in of a main file holds this much of it ([`recovered`]).
const MAX_PAGE: u64 = 65536;

/// The files SQLite keeps beside the database `path`: its WAL, SHM and rollback journal.
pub fn side_files(path: &Path) -> [PathBuf; 3] {
    ["-wal", "-shm", "-journal"].map(|s| {
        let mut p = path.as_os_str().to_owned();
        p.push(s);
        p.into()
    })
}

/// What a database file's files say its last committed state is.
#[derive(Debug, PartialEq, Eq)]
pub enum Committed {
    /// Its schema version (`user_version`) as SQLite reads it once it has recovered what a crash
    /// left. An empty main file with nothing beside it is an empty database, version 0.
    Version(u32),
    /// The main file is missing or empty while a WAL or journal with content is beside it.
    /// Committed rows may be there, and SQLite would discard them on opening (a database of no
    /// pages deletes its WAL): nothing may open, replace or remove these files.
    Ambiguous(&'static str),
    /// Not a database, or one SQLite can't recover: why.
    NotDatabase(String),
}

/// Reads [`Committed`] for the database at `path`. Writes nothing beside it and creates no file
/// there; see the module docs for what each case reads. A symlinked path is resolved first, as
/// SQLite resolves it: the journal and WAL the writer uses are beside the file it links to. A
/// WAL or journal that isn't a regular file (a FIFO would block a read) is refused before
/// anything opens it.
pub fn committed(path: &Path) -> Result<Committed> {
    committed_using(path, &[])
}

/// [`committed`], with `extra` workspaces for recovery stand-ins tried after the usual ones (an
/// offline backup offers the directory it writes to).
pub fn committed_using(path: &Path, extra: &[PathBuf]) -> Result<Committed> {
    // Scratch names are keyed on what the data directory's lock covers, before the file is
    // resolved: two data directories, each locked by its own check, never share a key even when
    // their databases link to one file.
    let prefix = scratch_prefix(&lock_key(path));
    let resolved = match std::fs::canonicalize(path) {
        Ok(p) => p,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => path.to_path_buf(),
        Err(e) => return Err(e).with_context(|| format!("resolve {}", path.display())),
    };
    let path = resolved.as_path();
    // What a check of this database left when it was stopped part way goes first.
    Scratch::sweep(&prefix, path, extra);
    let [wal, _shm, journal] = side_files(path);
    let (wal_len, journal_len) = (side_len(&wal)?, side_len(&journal)?);
    if wal_len == Some(u64::MAX) || journal_len == Some(u64::MAX) {
        return Ok(Committed::NotDatabase(
            "has a WAL or journal beside it that is not a regular file".into(),
        ));
    }
    let wal = wal_len.is_some_and(|n| n > 0).then_some(wal);
    let journal = journal_len.is_some_and(|n| n > 0).then_some(journal);
    let evidence = wal.is_some() || journal.is_some();
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(if evidence {
                Committed::Ambiguous("is missing but a WAL or journal with content is beside it")
            } else {
                Committed::NotDatabase("is missing".into())
            });
        }
        Err(e) => return Err(e).with_context(|| format!("stat {}", path.display())),
    };
    if !meta.is_file() {
        return Ok(Committed::NotDatabase("is not a regular file".into()));
    }
    if meta.len() == 0 {
        return Ok(if evidence {
            Committed::Ambiguous("is empty but a WAL or journal with content is beside it")
        } else {
            Committed::Version(0)
        });
    }
    if evidence {
        return recovered(
            &prefix,
            path,
            meta.len(),
            wal.as_deref(),
            journal.as_deref(),
            extra,
        );
    }
    if meta.len() < HEADER_LEN {
        return Ok(Committed::NotDatabase("is too short to be a database".into()));
    }
    let mut head = [0u8; 100];
    std::fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut head))
        .with_context(|| format!("read {}", path.display()))?;
    if &head[..16] != SQLITE_HEADER {
        return Ok(Committed::NotDatabase("is not an SQLite database".into()));
    }
    let Some(page_size) = page_size(u16::from_be_bytes([head[16], head[17]])) else {
        return Ok(Committed::NotDatabase("has an invalid page size".into()));
    };
    // What SQLite refuses to read: a read version past 2 (a newer file format), or payload
    // fractions other than 64, 32 and 32. A write version past 2 only makes it read-only.
    if head[19] > 2 {
        return Ok(Committed::NotDatabase(
            "needs a newer SQLite to read (file format read version above 2)".into(),
        ));
    }
    if head[21..24] != [64, 32, 32] {
        return Ok(Committed::NotDatabase("has invalid payload fractions".into()));
    }
    // SQLite needs at least 480 usable bytes a page (its size less the reserved space).
    if page_size - u64::from(head[20]) < 480 {
        return Ok(Committed::NotDatabase(
            "has a reserved space too large for its page size".into(),
        ));
    }
    if meta.len() < page_size {
        return Ok(Committed::NotDatabase(
            "does not contain a complete first database page".into(),
        ));
    }
    // The header's page count, when valid (its change counter matches the version-valid-for
    // number), must fit the file: SQLite refuses one that is shorter as corrupt (truncated).
    let declared = u64::from(be32(&head, 28));
    if declared != 0 && be32(&head, 24) == be32(&head, 92) && declared > meta.len() / page_size {
        return Ok(Committed::NotDatabase(
            "is shorter than its header says (truncated)".into(),
        ));
    }
    Ok(Committed::Version(header_version(&head)))
}

/// The length of a file beside the database: `None` when missing; a side "file" that isn't a
/// regular file counts as content (`u64::MAX`), so it is never taken for empty.
fn side_len(p: &Path) -> Result<Option<u64>> {
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.is_file() => Ok(Some(m.len())),
        Ok(_) => Ok(Some(u64::MAX)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("stat {}", p.display())),
    }
}

/// A page size from its header field (1 stands for 65536), when SQLite could have written it.
pub fn page_size(field: u16) -> Option<u64> {
    match field {
        1 => Some(65536),
        n if n >= 512 && n.is_power_of_two() => Some(u64::from(n)),
        _ => None,
    }
}

/// The schema version (`user_version`) a first page's header holds.
pub fn header_version(page1: &[u8]) -> u32 {
    be32(page1, 60)
}

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// Whether SQLite judged the files themselves bad (corrupt, or not a database): a refusal. Any
/// other SQLite failure (an I/O error, a full disk, a file it can't open) is operational, and
/// is returned as an error so the start is retried.
pub fn is_corruption(e: &rusqlite::Error) -> bool {
    matches!(
        e.sqlite_error_code(),
        Some(rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase)
    )
}

/// The version bundled SQLite reads from the files a crash left, recovered on stand-ins in a
/// private directory ([`Scratch`]), never on the originals:
///
/// - the main file: a sparse file of its length holding its first 64 KiB (the largest page
///   size), which is all `PRAGMA user_version` reads: it reads the first page and no schema;
/// - the journal, when it has content: copied whole (its rollback writes into the stand-in);
/// - the WAL, when it has content: hard-linked when there is no journal (the connection is then
///   read-only and opens it `O_RDONLY`: it can't write, checkpoint or remove it), else copied;
///   copied too when a link can't be made (another filesystem).
///
/// SQLite then does what it does on opening the originals: rolls the journal back (or not,
/// when its super-journal is gone), recovers the WAL into a private SHM, and reads the first
/// page. Costs, all explicit and only after a crash: 64 KiB written; the journal read and
/// written; the WAL read once by SQLite's recovery (as `Db::open` reads it again afterwards).
fn recovered(
    prefix: &str,
    path: &Path,
    main_len: u64,
    wal: Option<&Path>,
    journal: Option<&Path>,
    extra: &[PathBuf],
) -> Result<Committed> {
    // A workspace is used only if both the stand-ins and SQLite's recovery of them work there:
    // any failure other than SQLite's verdict on the files (a full disk or quota, a path longer
    // than SQLite takes) removes it and the next is tried.
    let mut last = None;
    for base in Scratch::workspaces(path, extra) {
        let scratch = match Scratch::prepare_in(&base, prefix, path, main_len, wal, journal) {
            Ok(scratch) => scratch,
            Err(e) => {
                last = Some(e);
                continue;
            }
        };
        #[cfg(test)]
        if let Err(e) = fail_hook::check_recovery(&base) {
            last = Some(e);
            continue;
        }
        let stand_in = scratch.dir.join("db");
        let mut version = read_version(&stand_in, journal.is_some());
        // A read of the WAL or journal that failed is damage to SQLite too: it is so only if they can
        // be read, and SQLite says it again.
        if version.as_ref().is_err_and(is_corruption) {
            if let Err(e) = read_side_files(&stand_in) {
                last = Some(e);
                continue;
            }
            version = read_version(&stand_in, journal.is_some());
        }
        match version {
            Ok(v) => {
                return Ok(match u32::try_from(v) {
                    Ok(v) => Committed::Version(v),
                    Err(_) => Committed::NotDatabase(format!("has an invalid schema version {v}")),
                });
            }
            Err(e) if is_corruption(&e) => {
                return Ok(Committed::NotDatabase(format!(
                    "cannot be recovered by SQLite: {e}"
                )));
            }
            Err(e) => {
                let failed: Result<()> = Err(e)
                    .with_context(|| format!("recover a copy of {} in {}", path.display(), base.display()));
                last = failed.err();
            }
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("no workspace for the stand-ins")))
}

/// Reads the files beside the stand-in at `stand_in` to their end.
fn read_side_files(stand_in: &Path) -> Result<()> {
    for file in side_files(stand_in) {
        match std::fs::File::open(&file).and_then(|mut f| std::io::copy(&mut f, &mut std::io::sink())) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(e).with_context(|| format!("read {}", file.display()));
            }
            _ => {}
        }
    }
    Ok(())
}

/// `PRAGMA user_version` of the stand-in at `stand_in`, which SQLite recovers as it opens it:
/// read-write when a journal is to be rolled back, read-only otherwise (the WAL may be a link to
/// the original's).
fn read_version(stand_in: &Path, journal: bool) -> rusqlite::Result<i64> {
    use rusqlite::OpenFlags;
    let mode = if journal {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    } else {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    };
    let conn = rusqlite::Connection::open_with_flags(stand_in, mode | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    conn.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    let v = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    conn.close().map_err(|(_, e)| e)?;
    Ok(v)
}

/// A private directory (0700) holding [`recovered`]'s stand-ins, removed with what it holds
/// when dropped: in `tmp/` beside the database when there is one (the data directory's, emptied
/// at every start, on the same filesystem so the WAL can be linked), else, or when the
/// stand-ins can't all be made or recovered there (a read-only `tmp/`, a full disk, a quota, a
/// path longer than SQLite takes), in the system's ([`recovered`]).
struct Scratch {
    dir: PathBuf,
}

impl Scratch {
    /// Removes the private directories named `prefix` ([`scratch_prefix`]) that a check of the
    /// database at `db` left in its workspaces when the process was stopped part way (a crash, a
    /// kill): `Drop` never ran, and the system's temporary directory or a backup's output
    /// directory is not cleaned at start. Safely: the prefix belongs to one data directory, and
    /// every check runs under that directory's lock, so no other check can be using them.
    fn sweep(prefix: &str, db: &Path, extra: &[PathBuf]) {
        for base in Self::workspaces(db, extra) {
            let Ok(entries) = std::fs::read_dir(&base) else {
                continue;
            };
            for e in entries.flatten() {
                if e.file_name().to_str().is_some_and(|n| n.starts_with(prefix))
                    && e.file_type().is_ok_and(|t| t.is_dir())
                {
                    #[expect(clippy::let_underscore_must_use, reason = "best-effort scratch cleanup")]
                    let _ = std::fs::remove_dir_all(e.path());
                }
            }
        }
    }

    /// Where stand-ins of the database at `db` may go, in order: `tmp/` beside it when it is a
    /// directory, the system's temporary directory, then `extra`.
    fn workspaces(db: &Path, extra: &[PathBuf]) -> Vec<PathBuf> {
        let beside = db
            .parent()
            .map(|p| p.join("tmp"))
            .filter(|p| std::fs::metadata(p).is_ok_and(|m| m.is_dir()));
        beside
            .into_iter()
            .chain([std::env::temp_dir()])
            .chain(extra.iter().cloned())
            .collect()
    }

    /// Makes the stand-ins in the workspace `base`: the main file's stand-in (a sparse file of its
    /// length holding its first 64 KiB), the journal copied, the WAL hard-linked when there is
    /// no journal and a link can be made, else copied.
    fn prepare_in(
        base: &Path,
        prefix: &str,
        db: &Path,
        main_len: u64,
        wal: Option<&Path>,
        journal: Option<&Path>,
    ) -> Result<Self> {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        let dir = base.join(format!("{prefix}{}", crate::util::random_hex(8)));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .with_context(|| format!("create {}", dir.display()))?;
        // Removed on any failure below.
        let scratch = Self { dir };
        #[cfg(test)]
        fail_hook::check(base)?;
        let stand_in = scratch.dir.join("db");
        {
            let mut src = std::fs::File::open(db).with_context(|| format!("open {}", db.display()))?;
            let mut dst = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&stand_in)
                .with_context(|| format!("create {}", stand_in.display()))?;
            std::io::copy(&mut (&mut src).take(main_len.min(MAX_PAGE)), &mut dst)
                .with_context(|| format!("write {}", stand_in.display()))?;
            dst.set_len(main_len)
                .with_context(|| format!("size {}", stand_in.display()))?;
        }
        let [s_wal, _, s_journal] = side_files(&stand_in);
        if let Some(j) = journal {
            std::fs::copy(j, &s_journal).with_context(|| format!("copy {}", j.display()))?;
        }
        if let Some(w) = wal {
            let linked = journal.is_none() && std::fs::hard_link(w, &s_wal).is_ok();
            if !linked {
                std::fs::copy(w, &s_wal).with_context(|| format!("copy {}", w.display()))?;
            }
        }
        Ok(scratch)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        #[expect(clippy::let_underscore_must_use, reason = "best-effort scratch cleanup")]
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The name every private directory of a check keyed `key` ([`lock_key`]) starts with: a hash of
/// it, so a check removes what an interrupted check under the same lock left
/// ([`Scratch::sweep`]) and never another's.
pub(crate) fn scratch_prefix(key: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    let hash = blake3::hash(key.as_os_str().as_bytes());
    format!(".db-check-{}-", &hash.to_hex()[..16])
}

/// What the data directory's lock covers for the database at `path`: its directory resolved (a
/// symlinked data directory is the directory it links to, the one the lock is taken on) with
/// the file's own name, not the file it may link to. Two separately locked data directories
/// whose databases link to one file get different keys.
pub(crate) fn lock_key(path: &Path) -> PathBuf {
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    match (std::fs::canonicalize(dir), path.file_name()) {
        (Ok(dir), Some(name)) => dir.join(name),
        _ => path.to_path_buf(),
    }
}

/// Fails the preparation of stand-ins in one workspace, after its directory is made (tests).
#[cfg(test)]
pub(crate) mod fail_hook {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    thread_local! {
        static FAIL_IN: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
        static RECOVERY_FAILS_IN: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
    }

    pub(crate) fn check(base: &Path) -> anyhow::Result<()> {
        if FAIL_IN.with(|f| f.borrow().as_deref() == Some(base)) {
            anyhow::bail!("injected failure making stand-ins in {}", base.display());
        }
        Ok(())
    }

    pub(crate) fn check_recovery(base: &Path) -> anyhow::Result<()> {
        if RECOVERY_FAILS_IN.with(|f| f.borrow().iter().any(|b| b == base)) {
            anyhow::bail!("injected failure recovering stand-ins in {}", base.display());
        }
        Ok(())
    }

    /// Stand-ins made in `base` fail on this thread, until `None`.
    pub(crate) fn fail_in(base: Option<PathBuf>) {
        FAIL_IN.with(|f| *f.borrow_mut() = base);
    }

    /// SQLite's recovery of stand-ins in each of `bases` fails on this thread, until emptied.
    pub(crate) fn fail_recovery_in(bases: Vec<PathBuf>) {
        RECOVERY_FAILS_IN.with(|f| *f.borrow_mut() = bases);
    }
}
