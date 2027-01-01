//! Diagnostics on the SSD (edge-unifi.md §1). While the SSD passes its checks, the service's
//! `tracing` lines ([`crate::diag`]) go to `<ssd_dir>/logs/edge.log` instead of stderr: under
//! systemd stderr is journald, which on UniFi keeps them on the eMMC (`/var/log`, and syslog's
//! copy). Otherwise (no `ssd_dir`, before the first check passes, the drive failing) they go to
//! stderr as before: eMMC writes are accepted while the SSD is unavailable.
//!
//! - The thread that logs never touches the SSD: lines go through a bounded queue to one writer
//!   thread, so a stalled drive never blocks the data path. A line the queue can't take goes to
//!   stderr, never dropped. The writer gives up a write on a drive that hangs, as other work there is
//!   ([`Target::run_step`]): the lines go to stderr from then on, and that one may be in the file as well.
//! - Each write opens `edge.log` (`O_APPEND | O_NOFOLLOW`), appends and closes: no file stays open
//!   on the SSD, so UniFi can unmount it. A write that fails goes to stderr, says once why, and asks
//!   for an SSD re-check; the file is tried again with the next line. While lines that should
//!   reach the SSD go to stderr, the target holds `diag_off_ssd` ([`Target::off_ssd`]).
//! - An append that fails part-way can leave the start of a line at the end of `edge.log`. The next
//!   line written there starts on a line of its own, so it's never read as part of that one.
//! - `logs/` must be a real directory (not a symlink, which could lead off the SSD) owned by the
//!   service's user. A line that would take the SSD below its free-space floor (the spool's rule,
//!   [`crate::storage::ssd_space`]) deletes the oldest rotated files first, else goes to stderr.
//! - Each line starts with its UTC time, which journald used to stamp.
//! - `edge.log` is renamed `edge.log.<n>` (`n` grows) at [`Limits::rotate_bytes`] or once its first
//!   line is [`Limits::rotate_age`] old. Rotated files whose last line is older than
//!   [`Limits::keep_age`] are deleted, then the oldest while all of them, `edge.log` included, are
//!   over [`Limits::max_total`]. Ages need a synchronised clock (README §2 Clocks): until then only
//!   sizes count. Before any line is written without one, the flag file [`UNDATED`] is made (or
//!   the line goes to stderr); while it's there no file is deleted by age, since their mtimes
//!   may come from a wrong clock. The first synchronised prune dates every rotated file from
//!   then and only then removes the flag, so a restart or a failure in between keeps it. Files are pruned at rotation and at the first write of each run.
//! - Only the service routes here ([`route_to`]), and not when stderr is a terminal (an interactive
//!   run keeps its lines there). Other subcommands use stderr. While it routes, the service also
//!   takes the lines picket-edge-helper and picket-edge-update relay to it
//!   ([`crate::diag_relay`]), and its panics ([`install_panic_hook`]): all follow the same rule.
//! - A line whose stderr write fails too is lost: [`lost`] counts them for the heartbeat.
//! - Every line is redacted before it goes anywhere ([`redacted`]): resolved secret values become
//!   their references and credentials of known shapes are scrubbed, as core does (#418).
//! - While the service routes, the lines that go to stderr are also kept in memory for the
//!   viewer, which reads them back with the files' ([`crate::diag_read`], #418).

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, IsTerminal as _, Write};
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::fs::{DirBuilderExt as _, FileExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock, Weak};
use std::time::{Duration, Instant};

use picket_api::files::MissingFile as _;
use picket_api::time::{SignedDuration, Timestamp};
use tokio::runtime::Handle;

use crate::fsutil;

/// The file lines are appended to, inside the log directory.
pub const FILE: &str = "edge.log";
/// The flag file: some file in the directory may have been written without a trusted clock.
pub const UNDATED: &str = "edge.log.undated";
const REMOVED: &str = "edge.log.removed";
/// The allocation unit [`FileLog::keep_floor`] reserves in (the usual filesystem block).
const BLOCK: u64 = 4096;
/// Lines the writer thread's queue holds before they go to stderr instead.
const QUEUE: usize = 4096;

/// Where lines go, asked for each line: [`crate::storage::Storage`] in the service.
pub trait Target: Send + Sync {
    /// The directory to write to now, or `None` for stderr.
    fn log_dir(&self) -> Option<PathBuf>;
    /// Whether wall-clock ages can be trusted.
    fn clock_synced(&self) -> bool;
    /// A write to [`Target::log_dir`] failed (the drive may be going).
    fn write_failed(&self);
    /// Lines meant for [`Target::log_dir`] go to stderr now, and why ([`off_reason`]), or no
    /// longer do (`None`: they reach it again, or there's no directory to reach). Said on change.
    fn off_ssd(&self, reason: Option<&'static str>);
    /// The log files in [`Target::log_dir`] grew (appends) or shrank (deletions) by `delta`
    /// allocated bytes: the SSD's running total between recounts ([`own_bytes`]).
    fn disk_delta(&self, _delta: i64) {}
    /// Runs `step`, which appends a line of `len` bytes in `dir`. An error if the drive hangs and the step was
    /// given up: it may still end later, before anything else is written there.
    fn run_step(self: Arc<Self>, _dir: &Path, _len: usize, step: Box<dyn FnOnce() + Send>) -> io::Result<()> {
        step();
        Ok(())
    }
}

/// Why a line didn't reach the log directory, `diag_off_ssd`'s detail: `floor` (the SSD is down
/// to its free-space floor), `dir_refused` (`logs/` or `edge.log` is a symlink, someone else's,
/// or open to others) or `write_error` (anything else).
pub fn off_reason(e: &io::Error) -> &'static str {
    match e.kind() {
        io::ErrorKind::StorageFull => "floor",
        io::ErrorKind::PermissionDenied => "dir_refused",
        _ if e.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) => "dir_refused",
        _ => "write_error",
    }
}

/// Rotation and retention.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub rotate_bytes: u64,
    pub rotate_age: SignedDuration,
    pub keep_age: SignedDuration,
    pub max_total: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            rotate_bytes: 64 << 20,
            rotate_age: SignedDuration::from_hours(24),
            keep_age: SignedDuration::from_hours(72),
            max_total: 1 << 30,
        }
    }
}

/// The `tracing` writer: each event is formatted into one [`LineWriter`], sent on when dropped.
#[derive(Clone, Copy, Debug, Default)]
pub struct DiagWriter;

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for DiagWriter {
    type Writer = LineWriter;

    fn make_writer(&'a self) -> Self::Writer {
        LineWriter { buf: Vec::new() }
    }
}

/// One event's text.
pub struct LineWriter {
    buf: Vec<u8>,
}

impl Write for LineWriter {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(b);
        Ok(b.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for LineWriter {
    fn drop(&mut self) {
        if !self.buf.is_empty() {
            dispatch(std::mem::take(&mut self.buf));
        }
    }
}

enum Msg {
    Line(Vec<u8>),
    Flush(mpsc::Sender<()>),
}

struct Global {
    tx: SyncSender<Msg>,
    router: Arc<Router>,
}

static GLOBAL: OnceLock<Option<Global>> = OnceLock::new();
/// Set once [`route_to`] has a writer thread: lines go through it from then on, until [`flush`].
/// A line is admitted to the queue under the read lock; `flush` closes admission under the write
/// lock, so no line can be queued behind its barrier.
static ADMIT: RwLock<bool> = RwLock::new(false);
/// The full queue sent a line to stderr since [`take_overflowed`] last looked.
static OVERFLOWED: AtomicBool = AtomicBool::new(false);
/// Lines lost since start: stderr refused them too ([`lost`]).
static LOST: AtomicU64 = AtomicU64::new(0);

/// Lines lost since start: their stderr write failed (after the SSD refused them, or while
/// lines go to stderr).
pub fn lost() -> u64 {
    LOST.load(Ordering::Relaxed)
}

/// Whether the service's lines go through the writer thread now ([`route_to`], until [`flush`]).
pub fn routed() -> bool {
    *ADMIT.read().unwrap_or_else(PoisonError::into_inner)
}

/// `diag_off_ssd`'s reason while the full queue sends lines to stderr (the writer can't keep up,
/// e.g. a stalled SSD write). Read by [`crate::storage::Storage`]'s periodic check, not the
/// writer, which may be the thing stalled.
pub const BACKLOG: &str = "backlog";

/// Whether the full queue sent any line to stderr since the last call.
pub fn take_overflowed() -> bool {
    OVERFLOWED.swap(false, Ordering::AcqRel)
}

/// Sends the service's lines to `target`'s directory from now on (module docs). Holds `target`
/// weakly: once it's gone, lines go to stderr again. Called in the runtime that gives up what hangs.
pub fn route_to(target: Weak<dyn Target>) {
    if io::stderr().is_terminal() {
        return;
    }
    let Some(g) = GLOBAL.get_or_init(start) else {
        return;
    };
    g.router.set_target(target);
    *ADMIT.write().unwrap_or_else(PoisonError::into_inner) = true;
}

/// Waits up to `timeout` for the lines queued so far to be written (before the process exits).
pub fn flush(timeout: Duration) {
    let Some(Some(g)) = GLOBAL.get() else {
        return;
    };
    // Lines from now on go straight to stderr, so none can land behind the barrier unwritten.
    if !std::mem::replace(&mut *ADMIT.write().unwrap_or_else(PoisonError::into_inner), false) {
        return;
    }
    if !barrier(g, timeout) {
        to_stderr(INCOMPLETE);
    }
}

/// Waits up to `timeout` for the writer to take every line queued before this call.
fn barrier(g: &Global, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    let (tx, rx) = mpsc::channel();
    // A full queue is waited on within the budget: the lines in it are still to be written.
    let mut msg = Msg::Flush(tx);
    loop {
        match g.tx.try_send(msg) {
            Ok(()) => break,
            Err(TrySendError::Full(m)) if Instant::now() < deadline => {
                msg = m;
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return false,
        }
    }
    rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .is_ok()
}

/// The writer thread's name: a panic there can't wait for itself.
const WRITER: &str = "diag-log";

/// Sends the service's panics where its lines go ([`route_to`]) rather than straight to stderr,
/// waiting up to a second for the writer to take one (the panic may end the process). Before
/// routing, after [`flush`], on the writer thread itself and when the writer doesn't take the
/// panic in time, it goes to stderr. Either way it is redacted first, as every line is.
pub fn install_panic_hook() {
    std::panic::set_hook(Box::new(move |info| {
        let text = format!("picket-edge: {}", picket_api::diag_relay::panic_text(info));
        let on_writer = std::thread::current().name() == Some(WRITER);
        match GLOBAL.get() {
            Some(Some(g)) if routed() && !on_writer => {
                dispatch(text.clone().into_bytes());
                // Not taken in time: the process may end first, so say it on stderr too.
                if !barrier(g, Duration::from_secs(1)) {
                    to_stderr(&redacted(text.as_bytes()));
                }
            }
            _ => to_stderr(&redacted(text.as_bytes())),
        }
    }));
}

/// A line picket-edge-helper or picket-edge-update relayed ([`crate::diag_relay`]).
pub(crate) fn relayed(line: Vec<u8>) {
    dispatch(line);
}

/// Said at exit when queued lines may not have reached the SSD in time.
const INCOMPLETE: &[u8] = b"picket-edge: diagnostic lines still queued for the SSD at exit may be lost\n";

fn start() -> Option<Global> {
    let (tx, rx) = mpsc::sync_channel(QUEUE);
    let router = Arc::new(Router::new(FileLog::new(Limits::default())));
    let r = Arc::clone(&router);
    std::thread::Builder::new()
        .name(WRITER.into())
        .spawn(move || r.run(&rx))
        .ok()?;
    Some(Global { tx, router })
}

/// `line` as it may be written anywhere (#418): redacted ([`picket_lookup::secrets::redact_line`]),
/// so the file, the journal and every reader get the same text, and at most
/// [`picket_api::diag::MAX_LINE`] bytes of it.
pub fn redacted(line: &[u8]) -> Vec<u8> {
    let text = picket_lookup::secrets::redact_line(&String::from_utf8_lossy(line));
    picket_api::diag::capped(text).into_bytes()
}

/// Every line, the service's own, relayed or a panic, is redacted here, then queued for the
/// writer or written to stderr.
fn dispatch(line: Vec<u8>) {
    let line = redacted(&line);
    let refused = {
        let admit = ADMIT.read().unwrap_or_else(PoisonError::into_inner);
        match GLOBAL.get() {
            Some(Some(g)) if *admit => match g.tx.try_send(Msg::Line(line)) {
                Ok(()) => None,
                Err(TrySendError::Full(Msg::Line(l))) => {
                    OVERFLOWED.store(true, Ordering::Release);
                    Some(l)
                }
                Err(TrySendError::Disconnected(Msg::Line(l))) => Some(l),
                Err(_) => None,
            },
            _ => Some(line),
        }
    };
    // Outside the lock: stderr may block.
    if let Some(l) = refused {
        to_stderr(&l);
    }
}

fn to_stderr(line: &[u8]) {
    to(&mut io::stderr().lock(), line);
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Where lines go, and the runtime that was set in.
#[derive(Clone)]
struct Routed {
    target: Weak<dyn Target>,
    runtime: Option<Handle>,
}

/// Picks each line's destination and writes it there.
pub struct Router {
    target: Mutex<Option<Routed>>,
    file: Mutex<FileLog>,
}

impl Router {
    pub fn new(file: FileLog) -> Self {
        Self {
            target: Mutex::new(None),
            file: Mutex::new(file),
        }
    }

    pub fn set_target(&self, target: Weak<dyn Target>) {
        *lock(&self.target) = Some(Routed {
            target,
            runtime: Handle::try_current().ok(),
        });
    }

    fn run(&self, rx: &Receiver<Msg>) {
        for msg in rx {
            match msg {
                // Unlocked: stderr is locked per write, never across the SSD's I/O, which a
                // producer the full queue turned away may be waiting to use.
                Msg::Line(l) => self.write_line(&l, &mut io::stderr()),
                Msg::Flush(done) => {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "the flusher may have stopped waiting"
                    )]
                    let _ = done.send(());
                }
            }
        }
    }

    /// Writes `line` to the target's directory if it has one now, else (or if that fails) to
    /// `fallback`.
    pub fn write_line(&self, line: &[u8], fallback: &mut dyn Write) {
        let routed = lock(&self.target).clone();
        let Some(t) = routed.as_ref().and_then(|r| r.target.upgrade()) else {
            return to(fallback, line);
        };
        let _entered = routed
            .as_ref()
            .and_then(|r| r.runtime.as_ref())
            .map(Handle::enter);
        let Some(dir) = t.log_dir() else {
            // No directory to reach (the SSD is down, which says so itself): nothing held.
            if lock(&self.file).failing.take().is_some() {
                t.off_ssd(None);
            }
            return to(fallback, line);
        };
        {
            let written = self.append(&t, &dir, line);
            let mut file = lock(&self.file);
            let delta = std::mem::take(&mut file.delta);
            if delta != 0 {
                t.disk_delta(delta);
            }
            match written {
                Ok(()) => {
                    if file.failing.take().is_some() {
                        drop(file);
                        t.off_ssd(None);
                    }
                    return;
                }
                Err(e) => {
                    let reason = off_reason(&e);
                    let prev = file.failing.replace(reason);
                    drop(file);
                    if prev != Some(reason) {
                        t.off_ssd(Some(reason));
                    }
                    if prev.is_none() {
                        let note = format!(
                            " WARN can't write diagnostics to {}: {}; they go to stderr until it works again\n",
                            dir.display(),
                            crate::diag::cap(&e)
                        );
                        // Kept for the viewer as well, as any line that goes to stderr.
                        to(fallback, &redacted(note.as_bytes()));
                        t.write_failed();
                    }
                }
            }
        }
        to(fallback, line);
    }

    /// Appends `line` to the file in `dir`.
    fn append(&self, t: &Arc<dyn Target>, dir: &Path, line: &[u8]) -> io::Result<()> {
        // A write that is given up keeps its own, and the next one begins as after a start.
        let mut file = {
            let mut file = lock(&self.file);
            let next = FileLog {
                failing: file.failing,
                ..FileLog::with_space(file.limits, file.space)
            };
            std::mem::replace(&mut *file, next)
        };
        let (done, result) = mpsc::channel();
        let (at, text, synced) = (dir.to_owned(), line.to_owned(), t.clock_synced());
        let step = move || {
            let written = file.write(&at, &text, Timestamp::now(), synced);
            drop(done.send((file, written)));
        };
        Arc::clone(t).run_step(dir, line.len(), Box::new(step))?;
        let (file, written) = result.recv().map_err(io::Error::other)?;
        *lock(&self.file) = file;
        written
    }
}

/// Writes `line` to the fallback, counting it lost if that fails too. While the service routes
/// its lines, it's kept in [`crate::diag_read::BUFFER`] as well, for the viewer.
fn to(fallback: &mut dyn Write, line: &[u8]) {
    if routed() {
        crate::diag_read::BUFFER.push(line);
    }
    if fallback.write_all(line).is_err() {
        LOST.fetch_add(1, Ordering::Relaxed);
    }
}

/// `(available, floor)` bytes for the filesystem holding a path.
pub type SpaceFn = fn(&Path) -> Option<(u64, u64)>;

/// The rotating file in a log directory.
pub struct FileLog {
    limits: Limits,
    /// The SSD's free-space floor ([`crate::storage::ssd_space`]), left free as the spool does.
    space: SpaceFn,
    /// The directory and the time of its `edge.log`'s first line, once known.
    current: Option<(PathBuf, Timestamp)>,
    /// The first write of this run has pruned.
    pruned: bool,
    /// The last write failed, and why ([`off_reason`]).
    failing: Option<&'static str>,
    /// Allocated bytes the files gained (appends) less what deletions freed, since the router
    /// last took it ([`Target::disk_delta`]).
    delta: i64,
}

impl FileLog {
    pub fn new(limits: Limits) -> Self {
        Self::with_space(limits, crate::storage::ssd_space)
    }

    pub fn with_space(limits: Limits, space: SpaceFn) -> Self {
        Self {
            limits,
            space,
            current: None,
            pruned: false,
            failing: None,
            delta: 0,
        }
    }

    /// Appends `line`, stamped with `now`, to `<dir>/edge.log`, rotating and pruning first when
    /// due (module docs).
    pub fn write(&mut self, dir: &Path, line: &[u8], now: Timestamp, synced: bool) -> io::Result<()> {
        let mut rec = Vec::with_capacity(line.len().saturating_add(28));
        rec.extend_from_slice(picket_api::time::format_micros(&now).as_bytes());
        rec.push(b' ');
        rec.extend_from_slice(line);
        if !rec.ends_with(b"\n") {
            rec.push(b'\n');
        }
        let path = dir.join(FILE);
        let mut f = open_append(dir, &path)?;
        let len = f.metadata()?.len();
        if len == 0 {
            self.current = Some((dir.to_path_buf(), now));
        } else {
            let started = match &self.current {
                Some((d, t)) if d == dir => *t,
                _ => {
                    let t = first_stamp(&f).unwrap_or(now);
                    self.current = Some((dir.to_path_buf(), t));
                    t
                }
            };
            let rec_len = u64::try_from(rec.len()).unwrap_or(u64::MAX);
            let too_big = len.saturating_add(rec_len) > self.limits.rotate_bytes;
            let too_old = synced && now.duration_since(started) >= self.limits.rotate_age;
            if too_big || too_old {
                drop(f);
                rotate(dir, &path)?;
                self.prune(dir, now, synced);
                self.pruned = true;
                f = open_append(dir, &path)?;
                self.current = Some((dir.to_path_buf(), now));
            }
        }
        if !self.pruned {
            self.pruned = true;
            self.prune(dir, now, synced);
        }
        if ends_mid_line(&f)? {
            rec.insert(0, b'\n');
        }
        // What the append can allocate: its bytes in whole blocks, plus the block it may start in.
        let need = u64::try_from(rec.len())
            .unwrap_or(u64::MAX)
            .div_ceil(BLOCK)
            .saturating_add(1)
            .saturating_mul(BLOCK);
        self.keep_floor(dir, need)?;
        if !synced {
            // The clock can't date this line: the flag first (module docs), else not here.
            OpenOptions::new()
                .write(true)
                .create(true)
                .mode(0o640)
                .custom_flags(fsutil::o_nofollow())
                .open(dir.join(UNDATED))?;
        }
        let before = fsutil::allocated_bytes(&f.metadata()?);
        let written = f.write_all(&rec);
        // Counted even when the append failed part-way: what it allocated stays.
        if let Ok(m) = f.metadata() {
            self.delta = self
                .delta
                .saturating_add(fsutil::byte_delta(fsutil::allocated_bytes(&m), before));
        }
        written
    }

    /// Deletes a rotated file, counting what it frees.
    fn remove(&mut self, p: &Path, m: &fs::Metadata) -> bool {
        let Some(dir) = p.parent() else { return false };
        let range = deleted_range(p, m);
        if fs::remove_file(p).is_err() {
            return false;
        }
        self.delta = self
            .delta
            .saturating_add(fsutil::byte_delta(0, fsutil::allocated_bytes(m)));
        // Never block reclaiming space on an optional history write, or count a failed unlink.
        let marker = dir.join(REMOVED);
        let allocated = || fs::symlink_metadata(&marker).map_or(0, |m| fsutil::allocated_bytes(&m));
        let before = allocated();
        if record_removal(dir, range).is_err() {
            to_stderr(b"could not record diagnostic log retention\n");
        }
        self.delta = self.delta.saturating_add(fsutil::byte_delta(allocated(), before));
        true
    }

    /// Leaves the SSD's free-space floor free (the spool's rule, so diagnostics never push it
    /// into evicting records): the oldest rotated files go first; if that isn't enough, the line
    /// isn't written here. Space is measured again after each deletion, since a file a reader
    /// still holds open gives nothing back.
    fn keep_floor(&mut self, dir: &Path, need: u64) -> io::Result<()> {
        let space = self.space;
        let fits = || -> io::Result<bool> {
            let (avail, floor) =
                space(dir).ok_or_else(|| io::Error::other("can't read the SSD's free space"))?;
            Ok(avail >= floor.saturating_add(need))
        };
        if fits()? {
            return Ok(());
        }
        for (_, p, m) in rotated(dir).unwrap_or_default() {
            if self.remove(&p, &m) && fits()? {
                return Ok(());
            }
        }
        Err(io::Error::new(
            io::ErrorKind::StorageFull,
            "the SSD is down to its free-space floor",
        ))
    }

    /// Deletes rotated files past the age, then the oldest past the total.
    fn prune(&mut self, dir: &Path, now: Timestamp, synced: bool) {
        let Ok(mut files) = rotated(dir) else {
            return;
        };
        let flag = dir.join(UNDATED);
        // A flag that can't be looked at counts as there.
        let flagged = crate::diag_read::is_undated(dir);
        if synced && flagged {
            // Some files may carry a wrong clock's time: date them all from now, `edge.log`
            // included, then drop the flag. Nothing goes by age this time, nor while any of them
            // can't be dated.
            let current = dir.join(FILE);
            let dated = std::time::SystemTime::try_from(now).is_ok_and(|at| {
                let date = |p: &Path| match OpenOptions::new()
                    .read(true)
                    .custom_flags(fsutil::o_nofollow())
                    .open(p)
                {
                    Ok(f) => f.set_modified(at).is_ok(),
                    Err(e) => e.kind() == io::ErrorKind::NotFound,
                };
                date(&current) && files.iter().all(|(_, p, _)| date(p))
            });
            if dated {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "a flag left behind only delays age pruning by one more dating"
                )]
                let _ = fs::remove_file(&flag);
            }
        } else if synced {
            let keep_age = self.limits.keep_age;
            files.retain(|(_, p, m)| {
                let mtime = m.modified().ok();
                let old = mtime
                    .and_then(|t| Timestamp::try_from(t).ok())
                    .is_some_and(|t| now.duration_since(t) >= keep_age);
                !(old && self.remove(p, m))
            });
        }
        let current = fs::symlink_metadata(dir.join(FILE)).map_or(0, |m| m.len());
        let mut total = files
            .iter()
            .fold(current, |acc, (_, _, m)| acc.saturating_add(m.len()));
        for (_, p, m) in &files {
            if total <= self.limits.max_total {
                break;
            }
            if self.remove(p, m) {
                total = total.saturating_sub(m.len());
            }
        }
    }
}

/// Opens `edge.log` for appending, creating the directory if it's missing. The directory must be
/// a real one (not a symlink, which could lead off the SSD) owned by this process's user, as the
/// updater makes it.
fn open_append(dir: &Path, path: &Path) -> io::Result<File> {
    check_dir(dir).or_else(|e| {
        if e.kind() != io::ErrorKind::NotFound {
            return Err(e);
        }
        match DirBuilder::new().mode(0o750).create(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        check_dir(dir)
    })?;
    let f = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .mode(0o640)
        .custom_flags(fsutil::o_nofollow())
        .open(path)?;
    // An existing file keeps its own owner and mode: refuse one that would widen who can read
    // the service's diagnostics (left as it is for the operator).
    let m = f.metadata()?;
    if !m.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "edge.log isn't a regular file",
        ));
    }
    check_owner_mode(&m, "edge.log")?;
    Ok(f)
}

/// The bytes the service's own log files take in `dir` (what its retention can give back), or
/// 0 for a directory it wouldn't write to: Picket's share of the SSD ([`crate::storage`]).
pub(crate) fn own_bytes(dir: &Path) -> u64 {
    if check_dir(dir).is_err() {
        return 0;
    }
    let euid = rustix::process::geteuid().as_raw();
    let current = [FILE, UNDATED, REMOVED].into_iter().filter_map(|n| {
        fs::symlink_metadata(dir.join(n)).ok().filter(|m| {
            // An `edge.log` the writer refuses (open to others) is never rotated, so never freed.
            m.is_file() && m.uid() == euid && (n != FILE || check_owner_mode(m, FILE).is_ok())
        })
    });
    let rotated = rotated(dir).unwrap_or_default().into_iter().map(|(_, _, m)| m);
    current
        .chain(rotated)
        .fold(0u64, |acc, m| acc.saturating_add(fsutil::allocated_bytes(&m)))
}

/// `dir` is a real directory owned by the service's user that no one else can write or enter
/// beyond the group's read access.
pub(crate) fn check_dir(dir: &Path) -> io::Result<()> {
    let m = fs::symlink_metadata(dir)?;
    if !m.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "not a directory (a symlink or a file)",
        ));
    }
    check_owner_mode(&m, "the directory")
}

fn check_owner_mode(m: &fs::Metadata, what: &str) -> io::Result<()> {
    if m.uid() != rustix::process::geteuid().as_raw() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{what} is owned by another user"),
        ));
    }
    if m.mode() & picket_api::diag_relay::LOOSE_BITS != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{what} is open to others (mode {:o})", m.mode() & 0o7777),
        ));
    }
    Ok(())
}

/// Whether the file's last line has no newline: an append that failed part-way left it.
fn ends_mid_line(f: &File) -> io::Result<bool> {
    let Some(last) = f.metadata()?.len().checked_sub(1) else {
        return Ok(false);
    };
    let mut b = [0u8; 1];
    f.read_exact_at(&mut b, last)?;
    Ok(b != *b"\n")
}

/// The time stamped on the file's first line.
pub(crate) fn first_stamp(f: &File) -> Option<Timestamp> {
    let mut b = [0u8; 40];
    let n = f.read_at(&mut b, 0).ok()?;
    crate::diag_read::stamp(b.get(..n)?)
}

/// Inclusive first and last stamps in microseconds. Keep separate ranges across idle
/// periods. Bound the marker to a single small file, combining the oldest history first.
type RemovedRange = (i64, i64);
const MAX_RANGES: usize = 64;

pub(crate) fn removals(dir: &Path) -> io::Result<Option<Vec<RemovedRange>>> {
    let fd = fsutil::open_dir_nofollow(dir)?;
    let Some((bytes, meta)) = fsutil::read_at_bounded(&fd, REMOVED, BLOCK).missing_as_none()? else {
        return Ok(None);
    };
    check_owner_mode(&meta, REMOVED)?;
    let ranges: Vec<RemovedRange> = serde_json::from_slice(&bytes)?;
    if ranges.len() > MAX_RANGES || ranges.iter().any(|(lo, hi)| lo > hi) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Some(ranges))
}

fn record_removal(dir: &Path, range: Option<RemovedRange>) -> io::Result<()> {
    let mut ranges = removals(dir)?.unwrap_or_default();
    // Even an undated or unreadable deletion confirms a gap for an unbounded request.
    if let Some(range) = range {
        if ranges.len() >= MAX_RANGES {
            let (lo, hi) = ranges.remove(0);
            if let Some(first) = ranges.first_mut() {
                *first = (lo.min(first.0), hi.max(first.1));
            }
        }
        ranges.push(range);
    }
    let fd = fsutil::open_dir_nofollow(dir)?;
    fsutil::atomic_write_at(
        &fd,
        REMOVED,
        &serde_json::to_vec(&ranges)?,
        fsutil::WriteOpts::mode(0o640),
    )
}

/// Read the same stamps as the viewer, not mtime (which can be reset on clock sync).
/// A clock step can put either extreme in the middle. Keep only the line prefix
/// even for arbitrarily long or multi-line records.
fn deleted_range(path: &Path, meta: &fs::Metadata) -> Option<RemovedRange> {
    use std::io::{BufRead as _, BufReader, Read as _};
    if crate::diag_read::is_undated(path.parent()?) {
        return None;
    }
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(fsutil::o_nofollow())
        .open(path)
        .ok()?;
    let mut reader = BufReader::new(f.take(meta.len()));
    let mut range: Option<RemovedRange> = None;
    let mut head = Vec::with_capacity(40);
    loop {
        head.clear();
        if (&mut reader).take(40).read_until(b'\n', &mut head).ok()? == 0 {
            return range;
        }
        if !head.ends_with(b"\n") {
            reader.skip_until(b'\n').ok()?;
        }
        if let Some(at) = crate::diag_read::stamp(&head) {
            let t = at.as_microsecond();
            range = Some(range.map_or((t, t), |(lo, hi)| (lo.min(t), hi.max(t))));
        }
    }
}

/// Renames `edge.log` to `edge.log.<n>`, `n` one past the highest there. A listing that fails
/// fails the rotation, and an existing target is never replaced: either would lose a file.
fn rotate(dir: &Path, path: &Path) -> io::Result<PathBuf> {
    let next = numbered(dir, false)?
        .last()
        .map_or(1, |(n, _, _)| n.saturating_add(1));
    let to = dir.join(format!("{FILE}.{next}"));
    match fs::symlink_metadata(&to) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => fs::rename(path, &to).map(|()| to),
        Err(e) => Err(e),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} already exists", to.display()),
        )),
    }
}

/// The service's own rotated files (the ones it may delete), oldest (lowest number) first.
pub(crate) fn rotated(dir: &Path) -> io::Result<Vec<(u64, PathBuf, fs::Metadata)>> {
    numbered(dir, true)
}

/// The oldest rotated file still present when retention has confirmedly deleted at least
/// `edge.log.1` (the lowest numbered `edge.log.<n>` entry in `dir` has `n > 1`, and is one of
/// the service's own regular files). Returns `None` if no older file is known to have been
/// removed.
pub(crate) fn oldest_pruned(dir: &Path) -> Option<PathBuf> {
    let all = numbered(dir, false).ok()?;
    let (lowest, _, _) = all.first()?;
    if *lowest <= 1 {
        return None;
    }
    rotated(dir).ok()?.into_iter().next().map(|(_, p, _)| p)
}

/// The `edge.log.<n>` files, lowest first; with `own_only`, just the service's own. Any listing
/// error fails it: a partial list could pick a rotation number that's taken.
fn numbered(dir: &Path, own_only: bool) -> io::Result<Vec<(u64, PathBuf, fs::Metadata)>> {
    numbered_in(fs::read_dir(dir)?, own_only)
}

/// [`numbered`], from a directory's entries. One deleted since it was listed is left out: a reader
/// lists the files while the writer's retention deletes them.
fn numbered_in(
    entries: impl IntoIterator<Item = io::Result<fs::DirEntry>>,
    own_only: bool,
) -> io::Result<Vec<(u64, PathBuf, fs::Metadata)>> {
    let mut out = Vec::new();
    for e in entries {
        let e = e?;
        let name = e.file_name();
        let Some(n) = name
            .to_str()
            .and_then(|s| s.strip_prefix(FILE)?.strip_prefix('.')?.parse::<u64>().ok())
        else {
            continue;
        };
        let m = match fs::symlink_metadata(e.path()) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            m => m?,
        };
        // Only the service's own files: the directory's approval says nothing about its contents.
        // Any entry takes its number; only the service's own regular files may be deleted.
        if !own_only || (m.is_file() && m.uid() == rustix::process::geteuid().as_raw()) {
            out.push((n, e.path(), m));
        }
    }
    out.sort_by_key(|(n, _, _)| *n);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(s: &str) -> Timestamp {
        picket_api::time::parse(s).unwrap()
    }

    #[test]
    fn a_credential_at_the_cut_is_redacted() {
        let url = "https://ann:hunter2@feeds.example/";
        // The cut would fall between the password and its `@`.
        let line = format!(
            "{}{url}{}\n",
            " ".repeat(picket_api::diag::MAX_LINE - 23),
            "x".repeat(100)
        );
        let out = String::from_utf8(redacted(line.as_bytes())).unwrap();
        assert!(
            !out.contains("ann:") && out.ends_with("…\n"),
            "{}",
            out.trim_start()
        );
    }

    #[test]
    fn a_line_redaction_makes_longer_is_still_capped() {
        let line = format!("{}{}\n", "x".repeat(60_000), "&sig=".repeat(1_000));
        let out = String::from_utf8(redacted(line.as_bytes())).unwrap();
        assert!(out.contains("&sig=[redacted]") && out.ends_with("…\n"));
        assert!(out.len() <= picket_api::diag::MAX_LINE, "{}", out.len());
    }

    #[test]
    fn lines_are_redacted_before_they_go_anywhere() {
        let line =
            b" WARN fetch https://ann:pw@feeds.example/l?token=t0k failed: authorization: Bearer abc\n";
        let out = String::from_utf8(redacted(line)).unwrap();
        assert_eq!(
            out,
            " WARN fetch https://[redacted]@feeds.example/l?token=[redacted] failed: authorization: [redacted]\n"
        );
        // A relayed line keeps its sender's name; invalid UTF-8 is replaced, not dropped.
        let out = redacted(b"picket-edge-helper: \xff cookie=s3cr3t\n");
        assert_eq!(out, "picket-edge-helper: \u{fffd} cookie=[redacted]\n".as_bytes());
    }

    fn small() -> Limits {
        Limits {
            rotate_bytes: 200,
            rotate_age: SignedDuration::from_hours(24),
            keep_age: SignedDuration::from_hours(72),
            max_total: 1000,
        }
    }

    /// Plenty of room above the floor, whatever the test machine's disk.
    fn roomy(_: &Path) -> Option<(u64, u64)> {
        Some((u64::MAX, 0))
    }

    fn log_with(limits: Limits) -> FileLog {
        FileLog::with_space(limits, roomy)
    }

    /// A `logs` directory as the edge creates it (the temp directory's own mode may be looser).
    fn logs_in(d: &tempfile::TempDir) -> PathBuf {
        let dir = d.path().join("logs");
        DirBuilder::new().mode(0o750).create(&dir).unwrap();
        fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o750)).unwrap();
        dir
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn stamps_lines_and_creates_the_directory() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("logs");
        let mut log = log_with(small());
        let now = ts("2026-12-07T05:00:00Z");
        log.write(&dir, b" WARN one\n", now, true).unwrap();
        log.write(&dir, b" WARN two", now, true).unwrap();
        let text = fs::read_to_string(dir.join(FILE)).unwrap();
        assert_eq!(
            text,
            "2026-12-07T05:00:00.000000Z  WARN one\n2026-12-07T05:00:00.000000Z  WARN two\n"
        );
        use std::os::unix::fs::PermissionsExt as _;
        // A restrictive umask may take more away; nothing beyond 0750, and the owner's access.
        let mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode & !0o750, 0, "{mode:o}");
        assert_eq!(mode & 0o700, 0o700, "{mode:o}");
    }

    #[test]
    fn rotates_by_size_and_age() {
        let d = tempfile::tempdir().unwrap();
        let dir = &logs_in(&d);
        let mut log = log_with(small());
        let t0 = ts("2026-12-07T00:00:00Z");
        let line = [b'x'; 60];
        for _ in 0..3 {
            log.write(dir, &line, t0, true).unwrap();
        }
        assert_eq!(names(dir), ["edge.log", "edge.log.1"]);
        // Age: only once the clock is synchronised. A new run reads the first line's time.
        let mut log = log_with(small());
        let late = ts("2026-12-08T00:00:01Z");
        log.write(dir, b"a", late, false).unwrap();
        assert_eq!(names(dir), ["edge.log", "edge.log.1", "edge.log.undated"]);
        log.write(dir, b"b", late, true).unwrap();
        assert_eq!(names(dir), ["edge.log", "edge.log.1", "edge.log.2"]);
        assert_eq!(
            fs::read_to_string(dir.join(FILE)).unwrap(),
            "2026-12-08T00:00:01.000000Z b\n"
        );
    }

    #[test]
    fn dates_files_written_before_the_clock_synced_from_the_sync() {
        let d = tempfile::tempdir().unwrap();
        let dir = &logs_in(&d);
        let mut log = log_with(small());
        // A clock four days behind: lines stamped (and files dated) now, the real time later.
        let behind = Timestamp::now();
        log.write(dir, b"a", behind, false).unwrap();
        assert!(dir.join(UNDATED).exists());
        let real = behind + SignedDuration::from_hours(96);
        // A restart in between: the mark is on disk. The first synced line rotates the file by
        // its first stamp's age; by the real clock it would look four days old.
        drop(log);
        let mut log = log_with(small());
        log.write(dir, b"b", real, true).unwrap();
        assert_eq!(names(dir), ["edge.log", "edge.log.1"], "dated, the flag gone");
        log.prune(dir, real, true);
        assert_eq!(names(dir), ["edge.log", "edge.log.1"]);
        // A full keep_age from the sync, it goes.
        log.prune(dir, real + SignedDuration::from_hours(73), true);
        assert_eq!(names(dir), ["edge.log", REMOVED]);
    }

    #[test]
    fn writes_nothing_undated_without_the_flag() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let dir = &logs_in(&d);
        let mut log = log_with(small());
        let now = Timestamp::now();
        log.write(dir, b"a", now, true).unwrap();
        // The flag can't be made: the unsynced line isn't written here.
        fs::set_permissions(dir, fs::Permissions::from_mode(0o550)).unwrap();
        let before = fs::read(dir.join(FILE)).unwrap();
        assert!(log.write(dir, b"b", now, false).is_err());
        assert_eq!(fs::read(dir.join(FILE)).unwrap(), before);
        fs::set_permissions(dir, fs::Permissions::from_mode(0o750)).unwrap();
    }

    #[test]
    fn dates_the_current_file_too_before_dropping_the_flag() {
        let d = tempfile::tempdir().unwrap();
        let dir = &logs_in(&d);
        let behind = Timestamp::now();
        // Unsynced lines, then the process stops before any synced line.
        log_with(small()).write(dir, b"a", behind, false).unwrap();
        let real = behind + SignedDuration::from_hours(96);
        // A synced prune (a new run's first) dates edge.log from now and drops the flag.
        log_with(small()).prune(dir, real, true);
        assert!(!dir.join(UNDATED).exists());
        let mtime = Timestamp::try_from(fs::metadata(dir.join(FILE)).unwrap().modified().unwrap()).unwrap();
        assert_eq!(mtime, real);
    }

    #[test]
    fn any_flag_entry_counts_as_there() {
        let d = tempfile::tempdir().unwrap();
        let dir = &logs_in(&d);
        fs::write(dir.join("edge.log.1"), b"x").unwrap();
        // Not a regular file (a dangling symlink): still a flag, so nothing goes by age.
        std::os::unix::fs::symlink("nowhere", dir.join(UNDATED)).unwrap();
        let later = Timestamp::now() + SignedDuration::from_hours(100);
        log_with(small()).prune(dir, later, true);
        assert!(dir.join("edge.log.1").exists(), "nothing by age");
    }

    #[test]
    fn numbers_past_any_taken_name() {
        let d = tempfile::tempdir().unwrap();
        let dir = &logs_in(&d);
        fs::create_dir(dir.join("edge.log.1")).unwrap();
        let mut log = log_with(small());
        let t0 = ts("2026-12-07T00:00:00Z");
        for _ in 0..3 {
            log.write(dir, &[b'x'; 60], t0, true).unwrap();
        }
        assert_eq!(names(dir), ["edge.log", "edge.log.1", "edge.log.2"]);
        assert!(dir.join("edge.log.1").is_dir(), "not ours to delete");
    }

    #[test]
    fn lists_the_other_files_when_one_goes_after_the_listing() {
        let d = tempfile::tempdir().unwrap();
        let dir = &logs_in(&d);
        for n in 1..=3 {
            fs::write(dir.join(format!("edge.log.{n}")), b"x").unwrap();
        }
        let entries: Vec<_> = fs::read_dir(dir).unwrap().collect();
        fs::remove_file(dir.join("edge.log.1")).unwrap();
        let left: Vec<u64> = numbered_in(entries, true)
            .unwrap()
            .into_iter()
            .map(|(n, _, _)| n)
            .collect();
        assert_eq!(left, [2, 3]);
    }

    #[test]
    fn prunes_by_age_and_total() {
        let d = tempfile::tempdir().unwrap();
        let dir = &logs_in(&d);
        for n in 1..=4 {
            fs::write(dir.join(format!("edge.log.{n}")), [b'x'; 300]).unwrap();
        }
        // Total: 4 × 300 + the line > 1000, so the oldest goes; nothing is old by mtime yet.
        let mut log = log_with(small());
        let now = Timestamp::now();
        log.write(dir, b"a", now, true).unwrap();
        assert_eq!(
            names(dir),
            ["edge.log", "edge.log.2", "edge.log.3", "edge.log.4", REMOVED]
        );
        // Age: three days on, every rotated file is past the window, but not while unsynced.
        let later = now + SignedDuration::from_hours(73);
        log_with(small()).prune(dir, later, false);
        assert_eq!(names(dir).len(), 5);
        log_with(small()).prune(dir, later, true);
        assert_eq!(names(dir), ["edge.log", REMOVED]);
    }

    #[test]
    fn counts_what_its_files_gain_and_free() {
        let d = tempfile::tempdir().unwrap();
        let dir = &logs_in(&d);
        let mut log = log_with(small());
        let now = Timestamp::now();
        // Enough to rotate (200 bytes) and prune by total (1000) many times over.
        for i in 0..200 {
            let line = format!("line {i} {}", "x".repeat(40));
            log.write(dir, line.as_bytes(), now, true).unwrap();
        }
        assert!(names(dir).len() > 1, "rotated");
        let own = |dir: &Path| i64::try_from(own_bytes(dir)).unwrap();
        assert_eq!(log.delta, own(dir));
        // Pruning by age frees what it deletes.
        log.prune(dir, now + SignedDuration::from_hours(73), true);
        assert_eq!(names(dir), ["edge.log", REMOVED]);
        assert_eq!(log.delta, own(dir));
    }

    #[test]
    fn keeps_the_free_space_floor() {
        // 10 bytes free above nothing, a floor of 100: the line needs ~30 more.
        fn tight(_: &Path) -> Option<(u64, u64)> {
            Some((10, 100))
        }
        let d = tempfile::tempdir().unwrap();
        let dir = &logs_in(&d);
        let now = ts("2026-12-07T05:00:00Z");
        // No rotated files to give back: the line isn't written here.
        let mut log = FileLog::with_space(small(), tight);
        let e = log.write(dir, b"a", now, true).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::StorageFull);
        assert_eq!(fs::metadata(dir.join(FILE)).unwrap().len(), 0);
        // Deleting rotated files that give no space back (a reader holds them open) isn't
        // credited: they all go and the line still isn't written here.
        for n in 1..=4 {
            fs::write(dir.join(format!("edge.log.{n}")), [b'x'; 50]).unwrap();
        }
        let e = log.write(dir, b"a", now, true).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::StorageFull);
        assert_eq!(names(dir), ["edge.log", REMOVED]);
        assert_eq!(fs::metadata(dir.join(FILE)).unwrap().len(), 0);
    }

    #[test]
    fn frees_rotated_files_until_the_floor_is_kept() {
        // 10 bytes free above nothing plus whatever deleting the 4 rotated blocks gives back, a
        // floor of 100: the line reserves two blocks (its own, and the one it may start in).
        fn freed(dir: &Path) -> Option<(u64, u64)> {
            let left: u64 = rotated(dir).unwrap().iter().map(|(_, _, m)| m.len()).sum();
            Some((10 + 4 * BLOCK - left, 100))
        }
        let d = tempfile::tempdir().unwrap();
        let dir = &logs_in(&d);
        let now = ts("2026-12-07T05:00:00Z");
        for n in 1..=4 {
            fs::write(dir.join(format!("edge.log.{n}")), vec![b'x'; 4096]).unwrap();
        }
        // Rotated files go, oldest first, until the line fits above the floor.
        let roomy_total = Limits {
            max_total: 1 << 20,
            ..small()
        };
        let before = i64::try_from(own_bytes(dir)).unwrap();
        let mut log = FileLog::with_space(roomy_total, freed);
        log.write(dir, b"a", now, true).unwrap();
        assert_eq!(names(dir), ["edge.log", "edge.log.4", REMOVED]);
        // The deleted files count as freed.
        assert_eq!(before + log.delta, i64::try_from(own_bytes(dir)).unwrap());
    }

    #[test]
    fn counts_only_its_own_log_files() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let dir = &logs_in(&d);
        let mut log = log_with(small());
        log.write(dir, b"a", Timestamp::now(), true).unwrap();
        let own = own_bytes(dir);
        assert!(own > 0);
        // Files retention would never delete don't count.
        fs::write(dir.join("other"), vec![b'x'; 64 << 10]).unwrap();
        fs::create_dir(dir.join("edge.log.7")).unwrap();
        assert_eq!(own_bytes(dir), own);
        // Nor an edge.log the writer refuses (never rotated, so never freed).
        let file = dir.join(FILE);
        let file_bytes = fsutil::allocated_bytes(&fs::metadata(&file).unwrap());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(own_bytes(dir), own - file_bytes);
        fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
        // Nor anything in a directory the logger refuses.
        fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(own_bytes(dir), 0);
    }

    #[test]
    fn refuses_loose_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("logs");
        let now = ts("2026-12-07T05:00:00Z");
        let mut log = log_with(small());
        log.write(&dir, b"a", now, true).unwrap();
        // A world-readable edge.log is left as it is and not written to.
        let file = dir.join(FILE);
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        let before = fs::metadata(&file).unwrap().len();
        assert!(log.write(&dir, b"b", now, true).is_err());
        assert_eq!(fs::metadata(&file).unwrap().len(), before);
        assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o644);
        // Likewise a directory others can enter.
        fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(log.write(&dir, b"c", now, true).is_err());
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o750)).unwrap();
        log.write(&dir, b"d", now, true).unwrap();
    }

    #[test]
    fn refuses_a_symlinked_directory() {
        let d = tempfile::tempdir().unwrap();
        let elsewhere = d.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        let dir = d.path().join("logs");
        std::os::unix::fs::symlink(&elsewhere, &dir).unwrap();
        let now = ts("2026-12-07T05:00:00Z");
        let mut log = log_with(small());
        assert!(log.write(&dir, b"a", now, true).is_err());
        assert!(names(&elsewhere).is_empty());
    }

    struct Fake {
        dir: Option<PathBuf>,
        failed: AtomicBool,
        off: Mutex<Vec<Option<&'static str>>>,
        delta: Mutex<i64>,
    }

    fn fake(dir: Option<PathBuf>) -> Arc<Fake> {
        Arc::new(Fake {
            dir,
            failed: AtomicBool::new(false),
            off: Mutex::default(),
            delta: Mutex::default(),
        })
    }

    impl Target for Fake {
        fn log_dir(&self) -> Option<PathBuf> {
            self.dir.clone()
        }
        fn clock_synced(&self) -> bool {
            true
        }
        fn write_failed(&self) {
            self.failed.store(true, Ordering::SeqCst);
        }
        fn off_ssd(&self, reason: Option<&'static str>) {
            lock(&self.off).push(reason);
        }
        fn disk_delta(&self, delta: i64) {
            *lock(&self.delta) += delta;
        }
    }

    #[test]
    fn routes_to_the_file_or_falls_back() {
        let d = tempfile::tempdir().unwrap();
        let router = Router::new(log_with(small()));
        let mut out = Vec::new();
        // No target: the fallback.
        router.write_line(b"one\n", &mut out);
        assert_eq!(out, b"one\n");

        // A directory: the file, nothing on the fallback.
        let ok = fake(Some(d.path().join("logs")));
        let weak: Weak<dyn Target> = Arc::downgrade(&ok) as Weak<dyn Target>;
        router.set_target(weak);
        out.clear();
        router.write_line(b"two\n", &mut out);
        assert!(out.is_empty());
        assert!(
            fs::read_to_string(d.path().join("logs").join(FILE))
                .unwrap()
                .ends_with(" two\n")
        );

        // A write that fails: the fallback, one note, one re-check request.
        let blocked = d.path().join("blocked");
        fs::write(&blocked, b"").unwrap();
        let bad = fake(Some(blocked.join("logs")));
        router.set_target(Arc::downgrade(&bad) as Weak<dyn Target>);
        out.clear();
        router.write_line(b"three\n", &mut out);
        router.write_line(b"four\n", &mut out);
        let text = String::from_utf8(out.clone()).unwrap();
        assert_eq!(text.matches("can't write diagnostics").count(), 1, "{text}");
        assert!(text.ends_with("three\nfour\n"), "{text}");
        assert!(bad.failed.load(Ordering::SeqCst));
        assert_eq!(*lock(&bad.off), [Some("write_error")], "held once");

        // The target gone: the fallback.
        drop(bad);
        out.clear();
        router.write_line(b"five\n", &mut out);
        assert_eq!(out, b"five\n");

        // The file reachable again: lines go there and the condition clears.
        router.set_target(Arc::downgrade(&ok) as Weak<dyn Target>);
        out.clear();
        router.write_line(b"six\n", &mut out);
        assert!(out.is_empty());
        assert_eq!(*lock(&ok.off), [None]);
        // What its files took, as a recount finds it.
        let own = i64::try_from(own_bytes(&d.path().join("logs"))).unwrap();
        assert!(own > 0);
        assert_eq!(*lock(&ok.delta), own);
    }

    /// The SSD hangs in the middle of a write: once it counts as failing, that line and the next ones go to
    /// stderr. When the drive answers again, lines go to the file, and room is counted as before.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_write_on_a_drive_that_hangs_is_given_up() {
        use crate::storage::{SsdFailure, SsdState};

        static HUNG: Mutex<()> = Mutex::new(());
        static ASKED: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(0);
        fn hangs(_: &Path) -> Option<(u64, u64)> {
            ASKED.add_permits(1);
            drop(lock(&HUNG));
            Some((u64::MAX, 0))
        }

        const LONG: Duration = Duration::from_secs(30);
        let d = tempfile::tempdir().unwrap();
        let storage = crate::ssd_jobs::tests::storage(d.path());
        fs::create_dir(d.path().join("ssd")).unwrap();
        let file = d.path().join("ssd/logs").join(FILE);
        let router = Arc::new(Router::new(FileLog::with_space(Limits::default(), hangs)));
        router.set_target(Arc::downgrade(&storage) as Weak<dyn Target>);
        let (release, held) = mpsc::channel::<()>();
        let (holds, ready) = mpsc::channel();
        let drive = std::thread::spawn(move || {
            let _hung = lock(&HUNG);
            holds.send(()).unwrap();
            held.recv().unwrap_err();
        });
        ready.recv().unwrap();
        let (out, lines) = mpsc::channel();
        let (writer, r) = (Arc::clone(&router), Arc::clone(&router));
        // As in the service, a thread of its own.
        std::thread::spawn(move || {
            for line in ["one\n", "two\n"] {
                let mut text = Vec::new();
                writer.write_line(line.as_bytes(), &mut text);
                out.send(String::from_utf8(text).unwrap()).unwrap();
            }
        });
        tokio::time::timeout(LONG, ASKED.acquire())
            .await
            .unwrap()
            .unwrap()
            .forget();
        storage.publish_check(SsdState::Failing(SsdFailure::Stalled));
        let first = tokio::task::block_in_place(|| lines.recv_timeout(LONG)).expect("given up");
        assert!(
            first.contains("the SSD stopped answering") && first.ends_with("one\n"),
            "{first}"
        );
        assert_eq!(
            tokio::task::block_in_place(|| lines.recv_timeout(LONG)).unwrap(),
            "two\n"
        );

        drop(release);
        drive.join().unwrap();
        let ended = async {
            while storage.given_up().jobs > 0 {
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(LONG, ended).await.unwrap();
        storage.check_now();
        let mut out = Vec::new();
        tokio::task::block_in_place(|| r.write_line(b"three\n", &mut out));
        assert!(out.is_empty());
        let text = fs::read_to_string(&file).unwrap();
        assert!(text.ends_with(" three\n") && !text.contains("two"), "{text}");
        assert_eq!(storage.diag_log().reason.as_deref(), Some("not_routed"));
    }

    #[test]
    fn counts_lines_the_fallback_refuses_too() {
        struct Refusing;
        impl Write for Refusing {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::from(io::ErrorKind::BrokenPipe))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let d = tempfile::tempdir().unwrap();
        let router = Router::new(log_with(small()));
        let before = lost();
        // No target: the fallback refuses it.
        router.write_line(b"one\n", &mut Refusing);
        assert!(lost() > before);
        // A line that reaches the file isn't lost, whatever the fallback.
        let ok = fake(Some(d.path().join("logs")));
        router.set_target(Arc::downgrade(&ok) as Weak<dyn Target>);
        let mid = lost();
        router.write_line(b"two\n", &mut Refusing);
        assert_eq!(lost(), mid);
    }

    #[test]
    fn says_why_lines_are_off_the_ssd() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let dir = logs_in(&d);
        let router = Router::new(log_with(small()));
        let t = fake(Some(dir.clone()));
        router.set_target(Arc::downgrade(&t) as Weak<dyn Target>);
        let mut out = Vec::new();
        router.write_line(b"a\n", &mut out);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        router.write_line(b"b\n", &mut out);
        router.write_line(b"c\n", &mut out);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o750)).unwrap();
        router.write_line(b"d\n", &mut out);
        assert_eq!(*lock(&t.off), [Some("dir_refused"), None]);
        // The SSD going away clears it too: its own condition says so.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        router.write_line(b"e\n", &mut out);
        let gone = fake(None);
        router.set_target(Arc::downgrade(&gone) as Weak<dyn Target>);
        router.write_line(b"f\n", &mut out);
        assert_eq!(*lock(&gone.off), [None]);
        let floor = io::Error::new(io::ErrorKind::StorageFull, "x");
        assert_eq!(off_reason(&floor), "floor");
    }
}
