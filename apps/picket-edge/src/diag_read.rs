//! The edge's diagnostic lines read back a page at a time, for core's viewer (#418).
//!
//! - **Files.** `<ssd_dir>/logs/edge.log` and its rotated `edge.log.<n>` ([`crate::diag_log`]),
//!   newest first. A page opens a file, reads bounded slices backwards from where its cursor left
//!   off, and closes it: nothing stays open on the SSD between pages, so UniFi can still unmount
//!   it. Files are read only from the directory the writer uses now
//!   ([`crate::diag_log::Target::log_dir`]), so not while the SSD fails its checks. A page reads
//!   at most [`SCAN_BYTES`]; one that runs out gives what it found with a cursor to go on.
//! - **The buffer.** The lines the service writes to stderr while it routes its lines (the SSD
//!   isn't taking them) are also kept in memory, newest [`BUFFER_BYTES`] ([`BUFFER`]). A page
//!   merges them with the files' lines by time.
//! - **Order.** Each source gives its lines in the order they were written, newest first, and a
//!   page merges the two by time. A clock stepped back (before it is synchronised) can show a
//!   line written later, with an older time, above an earlier one; the order written is kept.
//! - **Cursors** hold a position in each: a sequence number in this run's buffer, and a file by
//!   device and inode (rotation renames a file and keeps its inode) with a byte offset. A cursor
//!   from an earlier run, or into a file retention deleted, says so ([`Gap`]).

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{FileExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex, PoisonError};

use picket_api::diag::{Gap, Line, MAX_LINE, PAGE_BYTES, PAGE_RECORDS, Page, Query, Severity, Source};
use picket_api::time::Timestamp;

use crate::diag_log::FILE;
use crate::fsutil;

/// The bytes of lines the buffer keeps (text and [`LINE_OVERHEAD`] each): the oldest go first.
pub const BUFFER_BYTES: usize = 2 << 20;
/// What a line costs beyond its text, in the buffer and in a page.
const LINE_OVERHEAD: usize = 64;
/// The most bytes a page reads from the files.
pub const SCAN_BYTES: u64 = 4 << 20;
/// The bytes read from a file at a time.
const CHUNK: u64 = 64 << 10;

/// A line as written, without the file's time stamp: its source, severity and text. Relayed
/// lines start with their sender's name ([`picket_api::diag_relay`]), the service's panics with
/// `picket-edge: `; then comes `tracing`'s level, right-aligned, unless the sender writes none.
/// Outside journald `tracing` puts its own time before the level: it's skipped.
fn parse(raw: &str) -> (Source, Severity, &str) {
    let (source, rest) = if let Some(r) = raw.strip_prefix("picket-edge-helper: ") {
        (Source::Helper, r)
    } else if let Some(r) = raw.strip_prefix("picket-edge-update: ") {
        (Source::Updater, r)
    } else {
        (Source::Edge, raw.strip_prefix("picket-edge: ").unwrap_or(raw))
    };
    let rest = match rest.split_once(' ') {
        Some((t, after))
            if t.starts_with(|c: char| c.is_ascii_digit()) && picket_api::time::parse(t).is_ok() =>
        {
            after
        }
        _ => rest,
    };
    let levels = [
        ("ERROR ", Severity::Error),
        ("WARN ", Severity::Warn),
        ("INFO ", Severity::Info),
        ("DEBUG ", Severity::Debug),
        ("TRACE ", Severity::Trace),
    ];
    let trimmed = rest.trim_start_matches(' ');
    for (word, severity) in levels {
        if let Some(text) = trimmed.strip_prefix(word) {
            return (source, severity, text.trim_start_matches(' '));
        }
    }
    let panic = rest.starts_with("thread '") && rest.contains(" panicked at ");
    (source, if panic { Severity::Error } else { Severity::Info }, rest)
}

/// A query's filter, checked once per line.
struct Filter {
    source: Source,
    severity: Option<Severity>,
    from: Option<Timestamp>,
    to: Option<Timestamp>,
    /// Lower-cased.
    text: Option<String>,
}

impl Filter {
    fn new(q: &Query) -> Self {
        Self {
            source: q.source,
            severity: q.severity,
            from: q.from,
            to: q.to,
            text: q.text.as_deref().filter(|t| !t.is_empty()).map(str::to_lowercase),
        }
    }

    fn matches(&self, source: Source, severity: Severity, at: Timestamp, text: &str) -> bool {
        source == self.source
            && self.severity.is_none_or(|s| severity >= s)
            && self.from.is_none_or(|t| at >= t)
            && self.to.is_none_or(|t| at < t)
            && self
                .text
                .as_deref()
                .is_none_or(|q| text.to_lowercase().contains(q))
    }
}

/// A line in the buffer: as written to stderr.
#[derive(Debug)]
struct Held {
    seq: u64,
    at: Timestamp,
    raw: String,
}

impl Held {
    fn cost(&self) -> usize {
        self.raw.len() + LINE_OVERHEAD
    }
}

/// The lines held, oldest first.
#[derive(Debug, Default)]
struct Ring {
    lines: VecDeque<Held>,
    bytes: usize,
    /// The last sequence number given; the first line gets 1, so 0 is older than any.
    seq: u64,
    /// Whether a line was ever dropped.
    dropped: bool,
}

/// The lines written to stderr while the service routes its lines (module docs).
#[derive(Debug)]
pub struct Buffer {
    /// This run's id in cursors: a cursor from another run is told apart.
    run: u64,
    cap: usize,
    ring: Mutex<Ring>,
}

/// The buffer [`crate::diag_log`] keeps stderr's lines in.
pub static BUFFER: LazyLock<Buffer> = LazyLock::new(|| Buffer::new(BUFFER_BYTES));

/// The buffer's lines a page may use, newest first, with what the page needs to know of it.
struct Snapshot {
    lines: Vec<(u64, Timestamp, Severity, String)>,
    /// The bound the lines are older than: never past the newest line held then.
    bound: u64,
    dropped: bool,
}

impl Buffer {
    /// An empty buffer of `cap` bytes.
    pub fn new(cap: usize) -> Self {
        Self {
            run: rand::random(),
            cap,
            ring: Mutex::default(),
        }
    }

    /// Keeps `line`, written to stderr now (already redacted, [`crate::diag_log`]).
    pub fn push(&self, line: &[u8]) {
        self.push_with(Timestamp::now, line);
    }

    /// Keeps `line`, stamped by `now` under the lock, so times follow sequence numbers.
    fn push_with(&self, now: impl FnOnce() -> Timestamp, line: &[u8]) {
        let raw = String::from_utf8_lossy(line).trim_end().to_owned();
        let mut ring = self.ring.lock().unwrap_or_else(PoisonError::into_inner);
        let at = now();
        ring.seq += 1;
        let h = Held {
            seq: ring.seq,
            at,
            raw,
        };
        ring.bytes += h.cost();
        ring.lines.push_back(h);
        while ring.bytes > self.cap {
            let Some(old) = ring.lines.pop_front() else {
                break;
            };
            ring.bytes -= old.cost();
            ring.dropped = true;
        }
    }

    /// The newest `limit` lines older than `bound` that `filter` matches, and one more if there
    /// is one, to tell whether more are left: no more can go in a page.
    fn older(&self, bound: u64, filter: &Filter, limit: usize) -> Snapshot {
        let ring = self.ring.lock().unwrap_or_else(PoisonError::into_inner);
        // Lines that come after this page aren't older than its cursor.
        let bound = bound.min(ring.seq.saturating_add(1));
        let lines = ring
            .lines
            .iter()
            .rev()
            .filter(|h| h.seq < bound)
            .filter_map(|h| {
                let (source, severity, text) = parse(&h.raw);
                filter
                    .matches(source, severity, h.at, text)
                    .then(|| (h.seq, h.at, severity, text.to_owned()))
            })
            .take(limit.saturating_add(1))
            .collect();
        Snapshot {
            lines,
            bound,
            dropped: ring.dropped,
        }
    }
}

/// A file by identity: rotation renames it, keeping both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileId {
    dev: u64,
    ino: u64,
}

impl FileId {
    fn of(m: &fs::Metadata) -> Self {
        Self {
            dev: m.dev(),
            ino: m.ino(),
        }
    }
}

/// Where the files' unread lines end: before `off` in `file`, then all of each older file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FilePos {
    At(FileId, u64),
    /// No file lines are left (or none can be read).
    Done,
}

/// A page's position (module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cursor {
    run: u64,
    /// The buffer's lines older than this sequence number are unread; 0 when none were held.
    mem: u64,
    file: FilePos,
}

impl Cursor {
    fn encode(self) -> String {
        match self.file {
            FilePos::At(id, off) => format!("{:x}.{}.{}.{}.{}", self.run, self.mem, id.dev, id.ino, off),
            FilePos::Done => format!("{:x}.{}.-", self.run, self.mem),
        }
    }

    fn decode(s: &str) -> Option<Self> {
        let mut parts = s.split('.');
        let run = u64::from_str_radix(parts.next()?, 16).ok()?;
        let mem = parts.next()?.parse().ok()?;
        let file = match (parts.next()?, parts.next(), parts.next()) {
            ("-", None, None) => FilePos::Done,
            (dev, Some(ino), Some(off)) => FilePos::At(
                FileId {
                    dev: dev.parse().ok()?,
                    ino: ino.parse().ok()?,
                },
                off.parse().ok()?,
            ),
            _ => return None,
        };
        parts.next().is_none().then_some(Self { run, mem, file })
    }
}

/// The cursor isn't one this edge gave.
#[derive(Debug, PartialEq, Eq)]
pub struct BadCursor;

struct Entry {
    id: FileId,
    path: PathBuf,
    number: Option<u64>,
}

/// The service's own regular files, newest first, as the writer's retention counts them.
fn listing(dir: &Path) -> std::io::Result<Vec<Entry>> {
    let mut out = Vec::new();
    let path = dir.join(FILE);
    match fs::symlink_metadata(&path) {
        Ok(m) if m.is_file() && m.uid() == rustix::process::geteuid().as_raw() => {
            out.push(Entry {
                id: FileId::of(&m),
                path,
                number: None,
            });
        }
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    for (number, path, m) in crate::diag_log::rotated(dir)?.into_iter().rev() {
        let id = FileId::of(&m);
        // A rotation between the two looks can show one file twice.
        if !out.iter().any(|entry| entry.id == id) {
            out.push(Entry {
                id,
                path,
                number: Some(number),
            });
        }
    }
    Ok(out)
}

enum OpenFile {
    Opened(File, Option<u64>, u64),
    Missing,
    Unreadable,
}

/// Retry a rename during rotation. Only a successful listing can confirm absence.
fn open(dir: &Path, id: FileId) -> OpenFile {
    for _ in 0..3 {
        let Ok(entries) = listing(dir) else {
            return OpenFile::Unreadable;
        };
        let Some(entry) = entries.into_iter().find(|entry| entry.id == id) else {
            continue;
        };
        let f = match OpenOptions::new()
            .read(true)
            .custom_flags(fsutil::o_nofollow())
            .open(entry.path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return OpenFile::Unreadable,
        };
        let Ok(m) = f.metadata() else {
            return OpenFile::Unreadable;
        };
        if !m.is_file() || m.uid() != rustix::process::geteuid().as_raw() {
            return OpenFile::Unreadable;
        }
        if FileId::of(&m) == id {
            return OpenFile::Opened(f, entry.number, m.len());
        }
    }
    OpenFile::Missing
}

/// One line from a file.
struct Rec {
    id: FileId,
    /// Where it starts and ends in its file.
    start: u64,
    end: u64,
    at: Timestamp,
    source: Source,
    severity: Severity,
    text: String,
}

/// The time a line starts with, if it starts with one and a space.
pub(crate) fn stamp(line: &[u8]) -> Option<Timestamp> {
    let head = line.get(..line.len().min(40))?;
    let end = head.iter().position(|&c| c == b' ')?;
    picket_api::time::parse(std::str::from_utf8(head.get(..end)?).ok()?).ok()
}

/// The page read its [`SCAN_BYTES`].
struct OutOfBudget;

/// The files' lines, newest first, read backwards a [`CHUNK`] at a time.
struct Files<'a> {
    dir: Option<&'a Path>,
    /// The file being read, its identity, and its rotation number (`None` for `edge.log`).
    file: Option<(File, FileId, Option<u64>)>,
    /// The unread bytes kept: the file's bytes from `buf_start` up to where its lines are unread.
    buf: Vec<u8>,
    buf_start: u64,
    /// The leading bytes of `buf` not yet looked at for a line's start: the rest held none.
    unscanned: usize,
    pos: FilePos,
    /// The next matching line, read but not yet taken.
    pending: Option<Rec>,
    budget: u64,
    /// Where the page started in the files.
    started: FilePos,
    /// When a file disappeared while stepping to an older rotated file: the first timestamp of the
    /// file just finished, if readable.
    removed_after: Option<Option<Timestamp>>,
    /// True once this scan read `edge.log.1` through byte 0, so a concurrent prune of `.1` right
    /// afterwards is not misreported as missing history for this page.
    reached_first_rotated: bool,
    unreadable: bool,
}

impl<'a> Files<'a> {
    /// The files from `pos` (newest when `None`), and whether `pos` named a file that's gone.
    fn new(dir: Option<&'a Path>, pos: Option<FilePos>, budget: u64) -> (Self, bool) {
        let mut files = Self {
            dir: None,
            file: None,
            buf: Vec::new(),
            buf_start: 0,
            unscanned: 0,
            pos: FilePos::Done,
            pending: None,
            budget,
            started: FilePos::Done,
            removed_after: None,
            reached_first_rotated: false,
            unreadable: false,
        };
        if pos == Some(FilePos::Done) {
            return (files, false);
        }
        let Some(d) = dir else {
            // The SSD isn't passing now: a cursor keeps its place in the files for when it is.
            if let Some(p @ FilePos::At(..)) = pos {
                files.pos = p;
                files.started = p;
            }
            return (files, false);
        };
        match crate::diag_log::check_dir(d) {
            Ok(()) => files.dir = Some(d),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return (files, matches!(pos, Some(FilePos::At(..))));
            }
            Err(_) => {
                files.unreadable = true;
                return (files, false);
            }
        }
        let mut removed = false;
        match pos {
            None => match listing(d) {
                Ok(entries) => files.open_from(d, &entries, 0, None),
                Err(_) => files.unreadable = true,
            },
            Some(FilePos::At(id, off)) => match open(d, id) {
                OpenFile::Opened(f, num, len) => {
                    let off = off.min(len);
                    files.file = Some((f, id, num));
                    files.buf_start = off;
                    files.pos = FilePos::At(id, off);
                }
                OpenFile::Missing => removed = true,
                OpenFile::Unreadable => {
                    files.unreadable = true;
                    if let Ok(entries) = listing(d)
                        && let Some(i) = entries.iter().position(|e| e.id == id)
                    {
                        files.open_from(d, &entries, i + 1, None);
                    }
                }
            },
            Some(FilePos::Done) => {}
        }
        files.started = files.pos;
        (files, removed)
    }

    /// Opens the newest readable file at or after `start` in `entries`, continuing past
    /// unreadable rotations while keeping the unreadable gap flag set.
    fn open_from(
        &mut self,
        dir: &Path,
        entries: &[Entry],
        start: usize,
        prev_stamp: Option<Option<Timestamp>>,
    ) {
        for entry in entries.get(start..).unwrap_or_default() {
            match open(dir, entry.id) {
                OpenFile::Opened(f, num, len) => {
                    self.file = Some((f, entry.id, num));
                    self.buf_start = len;
                    self.pos = FilePos::At(entry.id, len);
                    return;
                }
                OpenFile::Unreadable => {
                    self.unreadable = true;
                }
                OpenFile::Missing => {
                    if let Some(stamp) = prev_stamp {
                        self.removed_after.get_or_insert(stamp);
                    }
                }
            }
        }
    }

    /// Where the unread lines end, for the next cursor.
    fn position(&self) -> FilePos {
        match &self.pending {
            Some(r) => FilePos::At(r.id, r.end),
            None => self.pos,
        }
    }

    /// After the page ran out of [`SCAN_BYTES`]: when it found no line start at all (one line
    /// longer than that), the next page goes on from where this one's reading stopped, so paging
    /// moves on; that line is shown only from there back.
    fn move_past_long_line(&mut self) {
        if self.pending.is_none()
            && self.pos == self.started
            && let Some((_, id, _)) = &self.file
        {
            self.pos = FilePos::At(*id, self.buf_start);
        }
    }

    /// The next line `filter` matches, without taking it.
    fn peek(&mut self, filter: &Filter) -> Result<Option<&Rec>, OutOfBudget> {
        if self.pending.is_none() {
            while let Some(r) = self.next_rec()? {
                if filter.matches(r.source, r.severity, r.at, &r.text) {
                    self.pending = Some(r);
                    break;
                }
            }
        }
        Ok(self.pending.as_ref())
    }

    fn take(&mut self) -> Option<Rec> {
        self.pending.take()
    }

    /// The next line back, moving to the next older file at the start of one.
    fn next_rec(&mut self) -> Result<Option<Rec>, OutOfBudget> {
        loop {
            let Some(id) = self.file.as_ref().map(|(_, id, _)| *id) else {
                return Ok(None);
            };
            if let Some(r) = self.last_rec(id) {
                return Ok(Some(r));
            }
            if self.buf_start == 0 {
                // What is left at the head of the file starts with no time: not a line.
                self.next_file(id);
                continue;
            }
            if self.budget == 0 {
                return Err(OutOfBudget);
            }
            let n = CHUNK.min(self.buf_start).min(self.budget);
            let from = self.buf_start - n;
            let mut chunk = vec![0u8; usize::try_from(n).unwrap_or(0)];
            self.budget -= n;
            let read = self
                .file
                .as_ref()
                .is_some_and(|(f, _, _)| f.read_exact_at(&mut chunk, from).is_ok());
            if !read {
                self.unreadable = true;
                self.next_file(id);
                continue;
            }
            let got = chunk.len();
            chunk.extend_from_slice(&self.buf);
            self.buf = chunk;
            self.buf_start = from;
            // The old first byte may start a line now that the byte before it is known.
            self.unscanned = (got + 1).min(self.buf.len());
        }
    }

    /// Takes the last line held in `buf` that starts with a time, if one does.
    fn last_rec(&mut self, id: FileId) -> Option<Rec> {
        let unscanned = std::mem::take(&mut self.unscanned);
        let starts = (0..unscanned).rev().filter(|&p| {
            // A line starts after a newline, or at the file's start.
            let at_line = if p == 0 {
                self.buf_start == 0
            } else {
                self.buf.get(p - 1) == Some(&b'\n')
            };
            at_line && self.buf.get(p).is_some_and(u8::is_ascii_digit)
        });
        for p in starts {
            let line = self.buf.get(p..).unwrap_or_default();
            let Some(at) = stamp(line) else {
                continue;
            };
            let space = line.iter().position(|&c| c == b' ').unwrap_or(0);
            let raw = String::from_utf8_lossy(line.get(space + 1..).unwrap_or_default());
            let (source, severity, text) = parse(raw.trim_end());
            let rec = Rec {
                id,
                start: self.buf_start + p as u64,
                end: self.buf_start + self.buf.len() as u64,
                at,
                source,
                severity,
                text: text.to_owned(),
            };
            self.buf.truncate(p);
            self.unscanned = p;
            self.pos = FilePos::At(id, rec.start);
            return Some(rec);
        }
        None
    }

    /// Moves to the file older than `id`, closing this one.
    fn next_file(&mut self, id: FileId) {
        let finished = self.buf_start == 0;
        let prev = self.file.take();
        let prev_num = prev.as_ref().and_then(|(_, _, n)| *n);
        if finished && prev_num == Some(1) {
            self.reached_first_rotated = true;
        }
        let prev_stamp = prev
            .as_ref()
            .and_then(|(f, _, _)| crate::diag_log::first_stamp(f));
        self.buf.clear();
        self.unscanned = 0;
        self.pos = FilePos::Done;
        let Some(dir) = self.dir else {
            return;
        };
        let Ok(list) = listing(dir) else {
            self.unreadable = true;
            return;
        };
        let Some(pos) = list.iter().position(|f| f.id == id) else {
            // If `edge.log.1` was already read to byte 0 and pruned right before `next_file`,
            // no older rotated file ever existed.
            if !list.is_empty() && !(finished && prev_num == Some(1)) {
                self.removed_after = Some(prev_stamp);
            }
            return;
        };
        self.open_from(dir, &list, pos + 1, Some(prev_stamp));
    }

    /// Report expiry on the page that exhausted the files. If we read the first
    /// rotation in full, use the snapshot taken before a concurrent prune.
    fn report_retention(
        &self,
        dir: &Path,
        q: &Query,
        history: std::io::Result<Option<bool>>,
        gaps: &mut Vec<Gap>,
    ) {
        let history = if self.reached_first_rotated {
            history
        } else {
            recorded_removal(dir, q)
        };
        // An observed disappearance can precede publication of its marker.
        let disappeared = self.removed_in_range(q.from, q.to);
        let numbered = matches!(history, Ok(None))
            && !self.unreadable
            && !self.reached_first_rotated
            && q.to.is_none()
            && confirmed_retention_removed(dir, q.from);
        if history.is_err() && !self.unreadable {
            gaps.push(Gap::Unreadable);
        }
        if matches!(history, Ok(Some(true))) || disappeared || numbered {
            gaps.push(Gap::Removed);
        }
    }

    /// The next file disappeared mid-scan. Without its marker the previous file
    /// can bound missing history from above, but cannot tell how early it began.
    fn removed_in_range(&self, from: Option<Timestamp>, to: Option<Timestamp>) -> bool {
        let Some(prev_stamp) = self.removed_after else {
            return false;
        };
        if from.is_none() && to.is_none() {
            return true;
        }
        if self.dir.is_some_and(is_undated) {
            return false;
        }
        to.is_none_or(|end| prev_stamp.is_some_and(|at| at <= end))
            && from.is_none_or(|start| prev_stamp.is_none_or(|at| start < at))
    }
}

pub(crate) fn is_undated(dir: &Path) -> bool {
    !matches!(
        fs::symlink_metadata(dir.join(crate::diag_log::UNDATED)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound
    )
}

/// Whether retention has confirmedly removed rotated files older than the oldest kept file in
/// `dir` and `from` reaches into the removed range (or `from` is `None`, asking for all kept
/// lines). When `from` is set, refuses to guess from an undated directory or when `from` is
/// within the oldest kept file; when `from` is `None`, a missing `edge.log.1` with a higher
/// rotated file present confirms removal regardless of timestamps.
fn confirmed_retention_removed(dir: &Path, from: Option<Timestamp>) -> bool {
    let Some(oldest_path) = crate::diag_log::oldest_pruned(dir) else {
        return false;
    };
    let Some(from) = from else {
        return true;
    };
    if is_undated(dir) {
        return false;
    }
    let Ok(f) = OpenOptions::new()
        .read(true)
        .custom_flags(fsutil::o_nofollow())
        .open(oldest_path)
    else {
        return false;
    };
    crate::diag_log::first_stamp(&f).is_some_and(|oldest| from < oldest)
}

/// A persisted interval includes both end stamps. A search excludes its upper bound.
/// Only a completely unbounded query can use evidence without trustworthy times.
fn recorded_removal(dir: &Path, q: &Query) -> std::io::Result<Option<bool>> {
    let Some(ranges) = crate::diag_log::removals(dir)? else {
        return Ok(None);
    };
    if q.from.is_none() && q.to.is_none() {
        return Ok(Some(true));
    }
    if is_undated(dir) || q.from.zip(q.to).is_some_and(|(from, to)| from >= to) {
        return Ok(Some(false));
    }
    Ok(Some(ranges.into_iter().any(|(lo, hi)| {
        Timestamp::from_microsecond(lo).is_ok_and(|first| q.to.is_none_or(|to| first < to))
            && Timestamp::from_microsecond(hi).is_ok_and(|last| q.from.is_none_or(|from| last >= from))
    })))
}

/// The page `q` asks for: lines from the files in `dir` (none when `None`: the SSD isn't passing)
/// and from [`BUFFER`].
pub fn page(dir: Option<&Path>, q: &Query) -> Result<Page, BadCursor> {
    page_from(&BUFFER, dir, q, SCAN_BYTES)
}

fn page_from(buffer: &Buffer, dir: Option<&Path>, q: &Query, scan: u64) -> Result<Page, BadCursor> {
    let limit = match q.limit {
        0 => PAGE_RECORDS,
        n => n.min(PAGE_RECORDS),
    };
    let filter = Filter::new(q);
    let cursor = q
        .cursor
        .as_deref()
        .map(|c| Cursor::decode(c).ok_or(BadCursor))
        .transpose()?;
    let mut gaps = Vec::new();
    let bound = match cursor {
        None => u64::MAX,
        Some(c) if c.run == buffer.run => c.mem,
        Some(c) => {
            // This run's lines are all newer than an earlier run's cursor; its own are gone.
            if c.mem != 0 {
                gaps.push(Gap::Restarted);
            }
            0
        }
    };
    let snap = buffer.older(bound, &filter, limit);
    let (mut files, removed) = Files::new(dir, cursor.map(|c| c.file), scan);
    // Snapshot before scanning. A file pruned after we read it is not missing here.
    let history = files.dir.map_or(Ok(None), |dir| recorded_removal(dir, q));

    let mut held = snap.lines.into_iter().peekable();
    let (mut items, mut bytes, mut more) = (Vec::new(), 0usize, false);
    let mut mem = snap.bound;
    loop {
        let Ok(next_file) = files.peek(&filter) else {
            files.move_past_long_line();
            more = true;
            break;
        };
        let file_at = next_file.map(|r| r.at);
        let take_file = match (file_at, held.peek()) {
            (None, None) => break,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (Some(f), Some((_, m, _, _))) => f >= *m,
        };
        let cost = if take_file {
            next_file.map_or(0, |r| r.text.len())
        } else {
            held.peek().map_or(0, |(_, _, _, t)| t.len())
        }
        .min(MAX_LINE)
            + LINE_OVERHEAD;
        if items.len() >= limit || (!items.is_empty() && bytes + cost > PAGE_BYTES) {
            more = true;
            break;
        }
        bytes += cost;
        let line = if take_file {
            let Some(r) = files.take() else { break };
            Line {
                id: format!("f{}.{}.{}", r.id.dev, r.id.ino, r.start),
                at: r.at,
                severity: r.severity,
                text: crate::diag::truncate(&r.text, MAX_LINE),
            }
        } else {
            let Some((seq, at, severity, text)) = held.next() else {
                break;
            };
            mem = seq;
            Line {
                id: format!("m{:x}.{seq}", buffer.run),
                at,
                severity,
                text: crate::diag::truncate(&text, MAX_LINE),
            }
        };
        items.push(line);
    }
    // Report confirmed retention expiry once when this page reaches the oldest retained file
    // (including page 1 and empty searches), without guessing when no rotated file was removed.
    let files_finished = cursor.map(|c| c.file) != Some(FilePos::Done) && files.position() == FilePos::Done;
    if files.unreadable {
        gaps.push(Gap::Unreadable);
    }
    if removed {
        // The cursor itself proves that this file was part of the scan. Its loss
        // doesn't depend on a trusted clock or on the writer publishing a marker.
        gaps.push(Gap::Removed);
    } else if files_finished && let Some(dir) = files.dir {
        files.report_retention(dir, q, history, &mut gaps);
    }
    // Said on the page that reaches the buffer's oldest line held (its next cursor holds none of
    // the buffer's, so it's said once), and only when the dropped lines were the cursor's to read.
    let held_left = held.peek().is_some();
    if !held_left && snap.dropped && snap.bound > 0 {
        gaps.push(Gap::Dropped);
    }
    let next_cursor = more.then(|| {
        Cursor {
            run: buffer.run,
            // 0 once the buffer holds no older line this query matches: nothing left to read
            // there, so no drop or restart to report again.
            mem: if held_left { mem } else { 0 },
            file: files.position(),
        }
        .encode()
    });
    Ok(Page {
        items,
        next_cursor,
        gaps,
    })
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    fn ts(s: &str) -> Timestamp {
        picket_api::time::parse(s).unwrap()
    }

    fn texts(p: &Page) -> Vec<&str> {
        p.items.iter().map(|l| l.text.as_str()).collect()
    }

    fn q(source: Source, limit: usize, cursor: Option<&str>) -> Query {
        Query {
            source,
            limit,
            cursor: cursor.map(str::to_owned),
            ..Query::default()
        }
    }

    /// A log directory as the writer leaves it.
    fn log_dir() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        fs::set_permissions(d.path(), fs::Permissions::from_mode(0o750)).unwrap();
        d
    }

    /// Appends lines stamped `at` second `n` (of 10:00).
    fn append(path: &Path, lines: &[(u32, &str)]) {
        let mut f = OpenOptions::new().create(true).append(true).open(path).unwrap();
        for (n, l) in lines {
            writeln!(f, "2026-12-10T10:00:{n:02}.000000Z {l}").unwrap();
        }
    }

    #[test]
    fn parse_tells_sources_and_levels_apart() {
        assert_eq!(
            parse(" WARN can't reach core"),
            (Source::Edge, Severity::Warn, "can't reach core")
        );
        assert_eq!(parse("ERROR boom"), (Source::Edge, Severity::Error, "boom"));
        assert_eq!(
            parse("picket-edge-helper: INFO picket_edge_helper: ready"),
            (Source::Helper, Severity::Info, "picket_edge_helper: ready")
        );
        assert_eq!(
            parse("picket-edge-update: can't take the lock: busy"),
            (Source::Updater, Severity::Info, "can't take the lock: busy")
        );
        assert_eq!(
            parse("picket-edge: thread 'main' panicked at src/x.rs:1:1:\nboom"),
            (
                Source::Edge,
                Severity::Error,
                "thread 'main' panicked at src/x.rs:1:1:\nboom"
            )
        );
        // Outside journald, `tracing`'s own time comes first.
        assert_eq!(
            parse("2026-12-10T10:00:00.000001Z  WARN late"),
            (Source::Edge, Severity::Warn, "late")
        );
        // A word that only starts like a level isn't one.
        assert_eq!(
            parse("INFORMATION"),
            (Source::Edge, Severity::Info, "INFORMATION")
        );
    }

    #[test]
    fn a_line_after_an_incomplete_append_is_its_own() {
        let d = log_dir();
        let mut log =
            crate::diag_log::FileLog::with_space(crate::diag_log::Limits::default(), |_| Some((u64::MAX, 0)));
        let first = ts("2026-12-10T10:00:00Z");
        log.write(d.path(), b"picket-edge-helper: ERROR cut short\n", first, true)
            .unwrap();
        // What an append that fails part-way leaves: the line's start, with no newline.
        let f = OpenOptions::new().write(true).open(d.path().join(FILE)).unwrap();
        f.set_len(f.metadata().unwrap().len() - 4).unwrap();
        let next = ts("2026-12-10T10:00:01Z");
        log.write(d.path(), b" WARN whole\n", next, true).unwrap();
        log.write(d.path(), b" WARN after\n", next, true).unwrap();

        let b = Buffer::new(BUFFER_BYTES);
        let read = |source| {
            let p = page_from(&b, Some(d.path()), &q(source, 0, None), SCAN_BYTES).unwrap();
            p.items
                .into_iter()
                .map(|l| (l.at, l.severity, l.text))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            read(Source::Edge),
            [
                (next, Severity::Warn, "after".to_owned()),
                (next, Severity::Warn, "whole".to_owned())
            ]
        );
        assert_eq!(
            read(Source::Helper),
            [(first, Severity::Error, "cut sh".to_owned())]
        );
    }

    #[test]
    fn the_buffer_pages_by_cursor_and_filter_and_says_when_it_dropped_lines() {
        let b = Buffer::new(BUFFER_BYTES);
        let at = ts("2026-12-10T10:00:00Z");
        for i in 0..5 {
            let level = if i % 2 == 0 { "WARN" } else { "INFO" };
            b.push_with(|| at, format!(" {level} line {i}\n").as_bytes());
        }
        b.push_with(|| at, b"picket-edge-helper: ERROR helper line\n");
        let p = page_from(&b, None, &q(Source::Edge, 2, None), SCAN_BYTES).unwrap();
        assert_eq!(texts(&p), ["line 4", "line 3"]);
        let p = page_from(
            &b,
            None,
            &q(Source::Edge, 2, p.next_cursor.as_deref()),
            SCAN_BYTES,
        )
        .unwrap();
        assert_eq!(texts(&p), ["line 2", "line 1"]);
        let p = page_from(
            &b,
            None,
            &q(Source::Edge, 2, p.next_cursor.as_deref()),
            SCAN_BYTES,
        )
        .unwrap();
        assert_eq!(texts(&p), ["line 0"]);
        assert_eq!((p.next_cursor, p.gaps), (None, Vec::new()));

        let warn = Query {
            severity: Some(Severity::Warn),
            text: Some("LINE".into()),
            ..q(Source::Edge, 10, None)
        };
        assert_eq!(
            texts(&page_from(&b, None, &warn, SCAN_BYTES).unwrap()),
            ["line 4", "line 2", "line 0"]
        );
        let helper = page_from(&b, None, &q(Source::Helper, 10, None), SCAN_BYTES).unwrap();
        assert_eq!(texts(&helper), ["helper line"]);
        assert_eq!(helper.items[0].severity, Severity::Error);

        let small = Buffer::new(3 * ("line 0".len() + 6 + LINE_OVERHEAD));
        for i in 0..5 {
            small.push_with(|| at, format!(" INFO line {i}").as_bytes());
        }
        let p = page_from(&small, None, &q(Source::Edge, 10, None), SCAN_BYTES).unwrap();
        assert_eq!(texts(&p), ["line 4", "line 3", "line 2"]);
        assert_eq!(p.gaps, vec![Gap::Dropped]);
        // Not while older lines are still to come.
        assert_eq!(
            page_from(&small, None, &q(Source::Edge, 2, None), SCAN_BYTES)
                .unwrap()
                .gaps,
            Vec::new()
        );
    }

    #[test]
    fn a_cursor_from_an_earlier_run_says_its_buffered_lines_are_gone() {
        let at = ts("2026-12-10T10:00:00Z");
        let earlier = Buffer::new(BUFFER_BYTES);
        earlier.push_with(|| at, b" INFO a");
        earlier.push_with(|| at, b" INFO b");
        let c = page_from(&earlier, None, &q(Source::Edge, 1, None), SCAN_BYTES)
            .unwrap()
            .next_cursor
            .unwrap();
        let now = Buffer::new(BUFFER_BYTES);
        now.push_with(|| at, b" INFO c");
        let p = page_from(&now, None, &q(Source::Edge, 10, Some(&c)), SCAN_BYTES).unwrap();
        assert!(p.items.is_empty() && p.next_cursor.is_none(), "{p:?}");
        assert_eq!(p.gaps, vec![Gap::Restarted]);
        assert_eq!(
            page_from(&now, None, &q(Source::Edge, 1, Some("nope")), SCAN_BYTES),
            Err(BadCursor)
        );
    }

    #[test]
    fn files_page_newest_first_across_rotation_with_multi_line_records() {
        let d = log_dir();
        let dir = d.path();
        append(&dir.join("edge.log.1"), &[(1, " INFO one"), (2, " WARN two")]);
        append(
            &dir.join("edge.log.2"),
            &[(3, "picket-edge-helper: INFO h3"), (4, " INFO four")],
        );
        append(
            &dir.join(FILE),
            &[
                (
                    5,
                    "picket-edge: thread 'w' panicked at x.rs:1:1:\nboom\nstack backtrace:",
                ),
                (6, " INFO six"),
            ],
        );
        let b = Buffer::new(BUFFER_BYTES);
        let mut seen = Vec::new();
        let mut cursor = None;
        loop {
            let p = page_from(&b, Some(dir), &q(Source::Edge, 2, cursor.as_deref()), SCAN_BYTES).unwrap();
            seen.extend(p.items.iter().map(|l| l.text.clone()));
            assert!(p.gaps.is_empty(), "{:?}", p.gaps);
            match p.next_cursor {
                Some(c) => cursor = Some(c),
                None => break,
            }
        }
        assert_eq!(
            seen,
            [
                "six",
                "thread 'w' panicked at x.rs:1:1:\nboom\nstack backtrace:",
                "four",
                "two",
                "one"
            ]
        );
        let helper = page_from(&b, Some(dir), &q(Source::Helper, 10, None), SCAN_BYTES).unwrap();
        assert_eq!(texts(&helper), ["h3"]);
        assert_eq!(helper.items[0].at, ts("2026-12-10T10:00:03Z"));
        // Nothing is read while the SSD isn't passing.
        assert!(
            page_from(&b, None, &q(Source::Edge, 10, None), SCAN_BYTES)
                .unwrap()
                .items
                .is_empty()
        );
    }

    #[test]
    fn a_cursor_follows_its_file_through_rotation_and_reports_a_deleted_one() {
        let d = log_dir();
        let dir = d.path();
        append(&dir.join("edge.log.1"), &[(1, " INFO one")]);
        append(&dir.join(FILE), &[(2, " INFO two"), (3, " INFO three")]);
        let b = Buffer::new(BUFFER_BYTES);
        let p = page_from(&b, Some(dir), &q(Source::Edge, 1, None), SCAN_BYTES).unwrap();
        assert_eq!(texts(&p), ["three"]);
        let c = p.next_cursor.unwrap();
        // The writer rotates and goes on in a new file.
        fs::rename(dir.join(FILE), dir.join("edge.log.2")).unwrap();
        append(&dir.join(FILE), &[(4, " INFO four")]);
        let p = page_from(&b, Some(dir), &q(Source::Edge, 10, Some(&c)), SCAN_BYTES).unwrap();
        assert_eq!(texts(&p), ["two", "one"]);
        assert!(p.gaps.is_empty());
        // Retention deletes the cursor's file.
        fs::remove_file(dir.join("edge.log.2")).unwrap();
        fs::remove_file(dir.join("edge.log.1")).unwrap();
        let p = page_from(&b, Some(dir), &q(Source::Edge, 10, Some(&c)), SCAN_BYTES).unwrap();
        assert!(p.items.is_empty() && p.next_cursor.is_none(), "{p:?}");
        assert_eq!(p.gaps, vec![Gap::Removed]);
    }

    #[test]
    fn buffered_lines_merge_with_the_files_by_time() {
        let d = log_dir();
        let dir = d.path();
        append(&dir.join(FILE), &[(1, " INFO file 1"), (3, " INFO file 3")]);
        let b = Buffer::new(BUFFER_BYTES);
        b.push_with(|| ts("2026-12-10T10:00:02Z"), b" WARN memory 2");
        b.push_with(|| ts("2026-12-10T10:00:04Z"), b" WARN memory 4");
        let p = page_from(&b, Some(dir), &q(Source::Edge, 3, None), SCAN_BYTES).unwrap();
        assert_eq!(texts(&p), ["memory 4", "file 3", "memory 2"]);
        let p = page_from(
            &b,
            Some(dir),
            &q(Source::Edge, 3, p.next_cursor.as_deref()),
            SCAN_BYTES,
        )
        .unwrap();
        assert_eq!(texts(&p), ["file 1"]);
        assert!(p.next_cursor.is_none());
    }

    #[test]
    fn a_page_reads_at_most_its_budget_then_goes_on_from_its_cursor() {
        let d = log_dir();
        let dir = d.path();
        let filler: Vec<(u32, String)> = (0..2000)
            .map(|_| (2, format!(" DEBUG {}", "x".repeat(100))))
            .collect();
        append(&dir.join(FILE), &[(1, " ERROR the one")]);
        let filler: Vec<(u32, &str)> = filler.iter().map(|(n, s)| (*n, s.as_str())).collect();
        append(&dir.join(FILE), &filler);
        let b = Buffer::new(BUFFER_BYTES);
        let errors = |cursor: Option<&str>| Query {
            severity: Some(Severity::Error),
            ..q(Source::Edge, 10, cursor)
        };
        let budget = 64 << 10;
        let mut cursor = None;
        let mut pages = 0;
        let found = loop {
            pages += 1;
            let p = page_from(&b, Some(dir), &errors(cursor.as_deref()), budget).unwrap();
            if !p.items.is_empty() {
                break texts(&p).join(",");
            }
            cursor = Some(p.next_cursor.expect("more to read"));
        };
        assert_eq!(found, "the one");
        assert!(pages > 2, "{pages}");
    }

    #[test]
    fn a_line_longer_than_the_budget_doesnt_stop_paging() {
        let d = log_dir();
        let dir = d.path();
        append(&dir.join(FILE), &[(1, " INFO before")]);
        let long = format!(" INFO {}", "x".repeat(200 << 10));
        append(&dir.join(FILE), &[(2, long.as_str())]);
        let b = Buffer::new(BUFFER_BYTES);
        let mut cursor = None;
        let mut texts_seen = Vec::new();
        for _ in 0..20 {
            let p = page_from(&b, Some(dir), &q(Source::Edge, 10, cursor.as_deref()), 64 << 10).unwrap();
            texts_seen.extend(p.items.iter().map(|l| l.text.clone()));
            match p.next_cursor {
                Some(c) => cursor = Some(c),
                None => break,
            }
        }
        assert_eq!(
            texts_seen.last().map(String::as_str),
            Some("before"),
            "{}",
            texts_seen.len()
        );
    }

    #[test]
    fn a_text_filter_sees_the_whole_line_and_later_buffered_lines_stay_out() {
        let d = log_dir();
        let dir = d.path();
        let long = format!(" INFO {}NEEDLE", "x".repeat(MAX_LINE + 10));
        append(&dir.join(FILE), &[(3, long.as_str())]);
        let b = Buffer::new(BUFFER_BYTES);
        let needle = Query {
            text: Some("needle".into()),
            ..q(Source::Edge, 10, None)
        };
        let p = page_from(&b, Some(dir), &needle, SCAN_BYTES).unwrap();
        assert_eq!(p.items.len(), 1);
        assert!(p.items[0].text.len() <= MAX_LINE);

        // A buffered line written after the first page isn't older than its cursor.
        b.push_with(|| ts("2026-12-10T10:00:01Z"), b" INFO older");
        append(&dir.join(FILE), &[(4, " INFO newer")]);
        let p = page_from(&b, Some(dir), &q(Source::Edge, 1, None), SCAN_BYTES).unwrap();
        assert_eq!(texts(&p), ["newer"]);
        b.push_with(|| ts("2026-12-10T10:00:09Z"), b" INFO later");
        let p = page_from(
            &b,
            Some(dir),
            &q(Source::Edge, 10, p.next_cursor.as_deref()),
            SCAN_BYTES,
        )
        .unwrap();
        assert_eq!(p.items.len(), 2);
        assert_eq!(p.items[1].text, "older");
        assert!(texts(&p).iter().all(|t| *t != "later"), "{:?}", texts(&p));
    }

    #[test]
    fn a_cursor_keeps_its_file_place_while_the_ssd_is_down_and_no_unrelated_drop_is_reported() {
        let d = log_dir();
        let dir = d.path();
        append(
            &dir.join(FILE),
            &[(1, " INFO one"), (2, " INFO two"), (3, " INFO three")],
        );
        let b = Buffer::new(3 * (" INFO memory".len() + LINE_OVERHEAD));
        let p = page_from(&b, Some(dir), &q(Source::Edge, 1, None), SCAN_BYTES).unwrap();
        assert_eq!(texts(&p), ["three"]);
        // The SSD fails: lines go to the buffer, and are written after this cursor, so not older.
        for _ in 0..5 {
            b.push_with(|| ts("2026-12-10T10:00:05Z"), b" INFO memory");
        }
        let c = p.next_cursor.unwrap();
        let p = page_from(&b, None, &q(Source::Edge, 10, Some(&c)), SCAN_BYTES).unwrap();
        // Nothing to read now; the buffer's drops weren't this cursor's lines to read.
        assert!(p.items.is_empty() && p.gaps.is_empty(), "{p:?}");
        // Back: the same cursor goes on in the files.
        let p = page_from(&b, Some(dir), &q(Source::Edge, 10, Some(&c)), SCAN_BYTES).unwrap();
        assert_eq!(texts(&p), ["two", "one"]);
        assert!(p.gaps.is_empty());
    }

    #[test]
    fn a_drop_is_said_when_the_buffer_runs_out_even_with_file_lines_to_come() {
        let d = log_dir();
        let dir = d.path();
        append(&dir.join(FILE), &[(1, " INFO file")]);
        let b = Buffer::new(2 * (" INFO memory".len() + LINE_OVERHEAD));
        for _ in 0..3 {
            b.push_with(|| ts("2026-12-10T10:00:05Z"), b" INFO memory");
        }
        let p = page_from(&b, Some(dir), &q(Source::Edge, 2, None), SCAN_BYTES).unwrap();
        assert_eq!(texts(&p), ["memory", "memory"]);
        assert_eq!(p.gaps, vec![Gap::Dropped]);
        let p = page_from(
            &b,
            Some(dir),
            &q(Source::Edge, 2, p.next_cursor.as_deref()),
            SCAN_BYTES,
        )
        .unwrap();
        assert_eq!((texts(&p), p.gaps.as_slice()), (vec!["file"], &[][..]));

        // A held line of another source left over: said once all the same.
        append(&dir.join(FILE), &[(2, " INFO file 2")]);
        let b = Buffer::new(2 * (" INFO memory".len() + LINE_OVERHEAD) + 64);
        b.push_with(|| ts("2026-12-10T10:00:05Z"), b" INFO memory");
        b.push_with(|| ts("2026-12-10T10:00:06Z"), b"picket-edge-helper: INFO memory");
        b.push_with(|| ts("2026-12-10T10:00:07Z"), b" INFO memory");
        let p = page_from(&b, Some(dir), &q(Source::Edge, 1, None), SCAN_BYTES).unwrap();
        assert_eq!(
            (texts(&p), p.gaps.as_slice()),
            (vec!["memory"], &[Gap::Dropped][..])
        );
        let p = page_from(
            &b,
            Some(dir),
            &q(Source::Edge, 1, p.next_cursor.as_deref()),
            SCAN_BYTES,
        )
        .unwrap();
        assert_eq!((texts(&p), p.gaps.as_slice()), (vec!["file 2"], &[][..]));
    }

    #[test]
    fn no_file_stays_open_after_a_page() {
        let d = log_dir();
        let dir = d.path();
        append(&dir.join(FILE), &[(1, " INFO one"), (2, " INFO two")]);
        let b = Buffer::new(BUFFER_BYTES);
        let p = page_from(&b, Some(dir), &q(Source::Edge, 1, None), SCAN_BYTES).unwrap();
        assert!(p.next_cursor.is_some());
        let open_here = fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(|e| fs::read_link(e.ok()?.path()).ok())
            .filter(|t| t.starts_with(dir))
            .count();
        assert_eq!(open_here, 0);
    }

    #[test]
    fn a_page_holds_at_most_page_bytes_but_always_one_line_cut_to_max_line() {
        let b = Buffer::new(BUFFER_BYTES);
        let at = ts("2026-12-10T10:00:00Z");
        let big = "x".repeat(PAGE_BYTES / 2);
        for _ in 0..3 {
            b.push_with(|| at, format!(" INFO {big}").as_bytes());
        }
        let p = page_from(&b, None, &q(Source::Edge, 0, None), SCAN_BYTES).unwrap();
        assert_eq!(p.items.len(), 1);
        assert!(p.next_cursor.is_some());
        b.push_with(|| at, format!(" INFO {}", "y".repeat(PAGE_BYTES * 2)).as_bytes());
        let p = page_from(&b, None, &q(Source::Edge, 0, None), SCAN_BYTES).unwrap();
        assert_eq!(p.items.len(), 1);
        assert!(p.items[0].text.len() <= MAX_LINE && p.items[0].text.ends_with('…'));
    }

    #[test]
    fn cursors_round_trip() {
        let id = FileId { dev: 2049, ino: 77 };
        for c in [
            Cursor {
                run: 0xabc,
                mem: 5,
                file: FilePos::At(id, 123),
            },
            Cursor {
                run: 1,
                mem: 0,
                file: FilePos::Done,
            },
        ] {
            assert_eq!(Cursor::decode(&c.encode()), Some(c));
        }
        assert_eq!(Cursor::decode("1.2.3.4"), None);
        assert_eq!(Cursor::decode("1.2.-.4"), None);
        assert_eq!(Cursor::decode("1.2.3.4.5.6"), None);
    }

    #[test]
    fn pruning_the_last_rotation_survives_restart_and_checks_both_bounds() {
        use crate::diag_log::{FileLog, Limits};
        let d = log_dir();
        let dir = d.path();
        let b = Buffer::new(BUFFER_BYTES);
        let at = |sec: u32| ts(&format!("2026-12-10T10:00:{sec:02}Z"));
        let gaps = |from: Option<u32>, to: Option<u32>| {
            let query = Query {
                from: from.map(at),
                to: to.map(at),
                text: Some("no-such-match".into()),
                ..q(Source::Edge, 10, None)
            };
            page_from(&b, Some(dir), &query, SCAN_BYTES).unwrap().gaps
        };
        let prune = |n| {
            // The next run's first write prunes even the only rotation by total size.
            let limits = Limits {
                max_total: 1,
                ..Limits::default()
            };
            FileLog::with_space(limits, |_| Some((u64::MAX, 0)))
                .write(dir, b" INFO kept", at(n), true)
                .unwrap();
            assert!(!dir.join("edge.log.1").exists());
        };
        let rotated = dir.join("edge.log.1");
        append(
            &rotated,
            &[(3, " INFO first"), (7, " WARN latest"), (5, " INFO stepped")],
        );
        assert!(gaps(None, None).is_empty());
        prune(10);
        assert_eq!(gaps(None, None), [Gap::Removed]);
        assert!(gaps(None, Some(3)).is_empty());
        assert!(gaps(Some(2), Some(3)).is_empty());
        assert_eq!(gaps(None, Some(4)), [Gap::Removed]);
        assert_eq!(gaps(Some(3), Some(4)), [Gap::Removed]);
        assert_eq!(gaps(Some(7), Some(8)), [Gap::Removed]);
        assert!(gaps(Some(5), Some(5)).is_empty());
        assert!(gaps(Some(8), None).is_empty());
        // Numbering restarts at one. Its presence must not hide the earlier deletion.
        append(&rotated, &[(12, " INFO later")]);
        assert_eq!(gaps(Some(3), Some(4)), [Gap::Removed]);
        prune(15);
        assert_eq!(gaps(Some(3), Some(4)), [Gap::Removed]);
        assert!(gaps(Some(8), Some(12)).is_empty());
        assert_eq!(gaps(Some(12), None), [Gap::Removed]);
        fs::write(dir.join(crate::diag_log::UNDATED), b"").unwrap();
        assert!(gaps(None, Some(4)).is_empty());
        assert!(gaps(Some(3), Some(4)).is_empty());
        assert_eq!(gaps(None, None), [Gap::Removed]);
    }

    #[test]
    fn losing_a_bounded_cursors_file_is_direct_evidence_even_without_trusted_stamps() {
        use crate::diag_log::{FileLog, Limits};
        let d = log_dir();
        let dir = d.path();
        let b = Buffer::new(BUFFER_BYTES);
        let mut query = Query {
            from: Some(ts("2026-12-10T10:00:07Z")),
            to: Some(ts("2026-12-10T10:00:10Z")),
            ..q(Source::Edge, 1, None)
        };
        fs::write(dir.join(crate::diag_log::UNDATED), b"").unwrap();
        append(&dir.join("edge.log.1"), &[(8, " INFO eight"), (9, " INFO nine")]);
        let first = page_from(&b, Some(dir), &query, SCAN_BYTES).unwrap();
        assert_eq!(texts(&first), ["nine"]);
        let limits = Limits {
            max_total: 1,
            ..Limits::default()
        };
        FileLog::with_space(limits, |_| Some((u64::MAX, 0)))
            .write(dir, b" INFO later", ts("2026-12-10T10:00:12Z"), false)
            .unwrap();
        assert!(
            page_from(&b, Some(dir), &query, SCAN_BYTES)
                .unwrap()
                .gaps
                .is_empty()
        );
        query.cursor = first.next_cursor;
        let next = page_from(&b, Some(dir), &query, SCAN_BYTES).unwrap();
        assert_eq!(next.gaps, [Gap::Removed]);
        assert!(next.next_cursor.is_none());
    }

    #[test]
    fn an_unreadable_cursor_file_is_a_read_gap_and_buffer_paging_continues() {
        let d = log_dir();
        let dir = d.path();
        let path = dir.join("edge.log.1");
        append(&path, &[(8, " INFO eight"), (9, " INFO nine")]);
        let b = Buffer::new(BUFFER_BYTES);
        for n in [1, 2] {
            b.push_with(|| ts(&format!("2026-12-10T10:00:0{n}Z")), b" INFO memory");
        }
        let page =
            |cursor: Option<&str>| page_from(&b, Some(dir), &q(Source::Edge, 1, cursor), SCAN_BYTES).unwrap();
        let first = page(None);
        assert_eq!(texts(&first), ["nine"]);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        if File::open(&path).is_err() {
            let next = page(first.next_cursor.as_deref());
            assert_eq!(next.gaps, [Gap::Unreadable]);
            assert_eq!(texts(&next), ["memory"]);
            assert!(next.next_cursor.is_some());
            assert!(page(next.next_cursor.as_deref()).gaps.is_empty());
            assert_eq!(page(None).gaps, [Gap::Unreadable]);
        }
    }

    #[test]
    fn confirmed_retention_expiry_is_reported_on_last_page_and_empty_searches_without_guessing() {
        let d = log_dir();
        let dir = d.path();
        // Only edge.log.2 and edge.log remain: edge.log.1 was removed by retention.
        append(
            &dir.join("edge.log.2"),
            &[(10, " INFO ten"), (11, " INFO eleven")],
        );
        append(&dir.join(FILE), &[(20, " INFO twenty")]);
        let b = Buffer::new(BUFFER_BYTES);

        // No `from`: reaches oldest kept file -> confirmed Removed.
        let p = page_from(&b, Some(dir), &q(Source::Edge, 10, None), SCAN_BYTES).unwrap();
        assert_eq!(texts(&p), ["twenty", "eleven", "ten"]);
        assert_eq!(p.gaps, vec![Gap::Removed]);

        // `from` earlier than oldest kept line (10s), with an empty search -> confirmed Removed.
        let empty_old = Query {
            from: Some(ts("2026-12-10T10:00:05Z")),
            text: Some("no-such-match".into()),
            ..q(Source::Edge, 10, None)
        };
        let p = page_from(&b, Some(dir), &empty_old, SCAN_BYTES).unwrap();
        assert!(p.items.is_empty());
        assert_eq!(p.gaps, vec![Gap::Removed]);

        // `from` at or after oldest kept line (10s) -> within kept range, no gap reported.
        let within = Query {
            from: Some(ts("2026-12-10T10:00:10Z")),
            text: Some("no-such-match".into()),
            ..q(Source::Edge, 10, None)
        };
        let p = page_from(&b, Some(dir), &within, SCAN_BYTES).unwrap();
        assert!(p.items.is_empty());
        assert!(p.gaps.is_empty());

        // Undated directory: explicit `from` does not guess from untrusted timestamps, while an
        // unbounded query (`from == None`) still confirms `edge.log.1` was removed.
        fs::write(dir.join(crate::diag_log::UNDATED), b"").unwrap();
        let p = page_from(&b, Some(dir), &empty_old, SCAN_BYTES).unwrap();
        assert!(p.gaps.is_empty());
        let p = page_from(&b, Some(dir), &q(Source::Edge, 10, None), SCAN_BYTES).unwrap();
        assert_eq!(p.gaps, vec![Gap::Removed]);
        fs::remove_file(dir.join(crate::diag_log::UNDATED)).unwrap();

        // While paging before reaching the oldest kept file, page 1 has no gap; page 2 has Removed.
        let p1 = page_from(&b, Some(dir), &q(Source::Edge, 1, None), SCAN_BYTES).unwrap();
        assert_eq!((texts(&p1), p1.gaps.as_slice()), (vec!["twenty"], &[][..]));
        let p2 = page_from(
            &b,
            Some(dir),
            &q(Source::Edge, 10, p1.next_cursor.as_deref()),
            SCAN_BYTES,
        )
        .unwrap();
        assert_eq!(
            (texts(&p2), p2.gaps.as_slice()),
            (vec!["eleven", "ten"], &[Gap::Removed][..])
        );

        // Exhausting both pruned files and an overflowing memory buffer on the same page reports
        // both Removed and Dropped without losing either warning.
        let small = Buffer::new(2 * (" INFO memory".len() + LINE_OVERHEAD));
        for _ in 0..4 {
            small.push_with(|| ts("2026-12-10T10:00:15Z"), b" INFO memory");
        }
        let p = page_from(&small, Some(dir), &q(Source::Edge, 20, None), SCAN_BYTES).unwrap();
        assert_eq!(p.gaps, vec![Gap::Removed, Gap::Dropped]);

        // An earlier-run cursor that also finishes pruned files reports both Restarted and Removed.
        let earlier = Buffer::new(BUFFER_BYTES);
        earlier.push_with(|| ts("2026-12-10T10:00:15Z"), b" INFO mem-old");
        let first = page_from(&earlier, Some(dir), &q(Source::Edge, 1, None), SCAN_BYTES).unwrap();
        let restarted_buf = Buffer::new(BUFFER_BYTES);
        let p = page_from(
            &restarted_buf,
            Some(dir),
            &q(Source::Edge, 10, first.next_cursor.as_deref()),
            SCAN_BYTES,
        )
        .unwrap();
        assert_eq!(p.gaps, vec![Gap::Restarted, Gap::Removed]);

        // When edge.log.1 still exists (nothing pruned), even an old `from` reports no gap.
        append(&dir.join("edge.log.1"), &[(8, " INFO eight")]);
        let p = page_from(&b, Some(dir), &empty_old, SCAN_BYTES).unwrap();
        assert!(p.gaps.is_empty());

        // Mid-scan disappearance respects `from` and `UNDATED`, and pruning `edge.log.1` after
        // reading it to byte 0 never falsely claims an older file disappeared.
        let mut f = Files::new(Some(dir), None, SCAN_BYTES).0;
        f.removed_after = Some(Some(ts("2026-12-10T10:00:10Z")));
        assert!(f.removed_in_range(None, None));
        assert!(f.removed_in_range(Some(ts("2026-12-10T10:00:09Z")), None));
        assert!(!f.removed_in_range(Some(ts("2026-12-10T10:00:10Z")), None));
        assert!(!f.removed_in_range(None, Some(ts("2026-12-10T10:00:09Z"))));
        assert!(f.removed_in_range(None, Some(ts("2026-12-10T10:00:10Z"))));
        fs::write(dir.join(crate::diag_log::UNDATED), b"").unwrap();
        assert!(!f.removed_in_range(Some(ts("2026-12-10T10:00:09Z")), None));
        assert!(f.removed_in_range(None, None));
        fs::remove_file(dir.join(crate::diag_log::UNDATED)).unwrap();

        let id1 = FileId::of(&fs::symlink_metadata(dir.join("edge.log.1")).unwrap());
        let (mut f1, removed) = Files::new(Some(dir), Some(FilePos::At(id1, 0)), SCAN_BYTES);
        assert!(!removed);
        fs::remove_file(dir.join("edge.log.1")).unwrap();
        f1.next_file(id1);
        assert!(
            !f1.removed_in_range(None, None),
            "pruning edge.log.1 after reading it must not invent an older file"
        );

        // An unreadable older rotated file must NOT be misclassified as retention removal.
        let p_unreadable = dir.join("edge.log.1");
        append(&p_unreadable, &[(5, " INFO unreadable")]);
        fs::set_permissions(&p_unreadable, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::File::open(&p_unreadable).is_err() {
            let p = page_from(&b, Some(dir), &q(Source::Edge, 20, None), SCAN_BYTES).unwrap();
            assert_eq!(p.gaps, [Gap::Unreadable]);
        }
        fs::set_permissions(&p_unreadable, fs::Permissions::from_mode(0o644)).unwrap();
    }

    #[test]
    fn unreadable_newest_intermediate_and_cursor_rotations_continue_to_older_readable_files() {
        let d = log_dir();
        let dir = d.path();
        let p1 = dir.join("edge.log.1");
        let p2 = dir.join("edge.log.2");
        let p3 = dir.join("edge.log.3");
        let p4 = dir.join("edge.log.4");
        let p_cur = dir.join(FILE);
        append(&p1, &[(1, " INFO rot1-a"), (2, " INFO rot1-b")]);
        append(&p2, &[(3, " INFO rot2-hidden")]);
        append(&p3, &[(4, " INFO rot3-hidden")]);
        append(&p4, &[(5, " INFO rot4-a"), (6, " INFO rot4-b")]);
        append(&p_cur, &[(7, " INFO cur-hidden")]);

        let b = Buffer::new(BUFFER_BYTES);
        b.push_with(|| ts("2026-12-10T10:00:00Z"), b" WARN mem-oldest");
        b.push_with(|| ts("2026-12-10T10:00:08Z"), b" WARN mem-newest");

        fs::set_permissions(&p_cur, fs::Permissions::from_mode(0o000)).unwrap();
        fs::set_permissions(&p3, fs::Permissions::from_mode(0o000)).unwrap();
        fs::set_permissions(&p2, fs::Permissions::from_mode(0o000)).unwrap();
        if File::open(&p_cur).is_err() {
            // Page with limit=1 to exercise cursor progress across unreadable newest and
            // consecutive unreadable intermediate rotations without loops, duplicates or false Removed.
            let mut seen = Vec::new();
            let mut unreadable_pages = 0usize;
            let mut cursor = None;
            let mut finished = false;
            for _ in 0..20 {
                let p = page_from(&b, Some(dir), &q(Source::Edge, 1, cursor.as_deref()), SCAN_BYTES).unwrap();
                assert!(
                    !p.gaps.contains(&Gap::Removed),
                    "must not report false Removed when rotations are unreadable: {:?}",
                    p.gaps
                );
                if p.gaps.contains(&Gap::Unreadable) {
                    unreadable_pages += 1;
                }
                seen.extend(p.items.into_iter().map(|l| l.text));
                match p.next_cursor {
                    Some(c) => cursor = Some(c),
                    None => {
                        finished = true;
                        break;
                    }
                }
            }
            assert!(finished, "paging must terminate cleanly with next_cursor == None");
            assert_eq!(
                seen,
                ["mem-newest", "rot4-b", "rot4-a", "rot1-b", "rot1-a", "mem-oldest"]
            );
            assert_eq!(
                unreadable_pages, 2,
                "unreadable gap reported once for skipped newest and once for skipped intermediate run"
            );

            // An active cursor whose file becomes unreadable continues into older readable rotations.
            let first = page_from(&b, Some(dir), &q(Source::Edge, 2, None), SCAN_BYTES).unwrap();
            assert_eq!(texts(&first), ["mem-newest", "rot4-b"]);
            assert_eq!(first.gaps, [Gap::Unreadable]);
            fs::set_permissions(&p4, fs::Permissions::from_mode(0o000)).unwrap();
            let second = page_from(
                &b,
                Some(dir),
                &q(Source::Edge, 10, first.next_cursor.as_deref()),
                SCAN_BYTES,
            )
            .unwrap();
            assert_eq!(second.gaps, [Gap::Unreadable]);
            assert_eq!(texts(&second), ["rot1-b", "rot1-a", "mem-oldest"]);
            assert!(second.next_cursor.is_none());
            fs::set_permissions(&p4, fs::Permissions::from_mode(0o644)).unwrap();
        }
        for p in [&p_cur, &p3, &p2] {
            fs::set_permissions(p, fs::Permissions::from_mode(0o644)).unwrap();
        }
    }

    #[test]
    fn unreadable_rotation_preserves_recorded_removal_marker_for_older_pruned_history() {
        use crate::diag_log::{FileLog, Limits};
        let d = log_dir();
        let dir = d.path();
        let b = Buffer::new(BUFFER_BYTES);
        let at = |sec: u32| ts(&format!("2026-12-10T10:00:{sec:02}Z"));

        // Prune edge.log.1 so a persisted removal marker is recorded.
        append(&dir.join("edge.log.1"), &[(1, " INFO pruned")]);
        let limits = Limits {
            max_total: 1,
            ..Limits::default()
        };
        FileLog::with_space(limits, |_| Some((u64::MAX, 0)))
            .write(dir, b" INFO kept", at(10), true)
            .unwrap();
        assert!(!dir.join("edge.log.1").exists());

        // Add a readable older rotation and an unreadable newer rotation.
        let p_old = dir.join("edge.log.2");
        let p_bad = dir.join(FILE);
        append(&p_old, &[(5, " INFO older-readable")]);
        fs::set_permissions(&p_bad, fs::Permissions::from_mode(0o000)).unwrap();
        if File::open(&p_bad).is_err() {
            let p = page_from(&b, Some(dir), &q(Source::Edge, 10, None), SCAN_BYTES).unwrap();
            assert_eq!(texts(&p), ["older-readable"]);
            assert_eq!(p.gaps, [Gap::Unreadable, Gap::Removed]);
            assert!(p.next_cursor.is_none());
        }
        fs::set_permissions(&p_bad, fs::Permissions::from_mode(0o644)).unwrap();
    }

    #[test]
    fn refused_directory_reports_unreadable_while_missing_or_unconfigured_dir_stays_clean() {
        let b = Buffer::new(BUFFER_BYTES);
        b.push_with(|| ts("2026-12-10T10:00:01Z"), b" WARN buf-1");
        b.push_with(|| ts("2026-12-10T10:00:02Z"), b" WARN buf-2");

        // 1. Unconfigured / failing SSD (`None`): buffer stays readable, no gap.
        let p = page_from(&b, None, &q(Source::Edge, 10, None), SCAN_BYTES).unwrap();
        assert_eq!(texts(&p), ["buf-2", "buf-1"]);
        assert!(p.gaps.is_empty());

        // 2. Directory not yet created on a fresh SSD (`NotFound`): clean on page 1,
        //    and `Removed` (not `Unreadable`) if an active file cursor's directory vanished.
        let parent = tempfile::tempdir().unwrap();
        let not_yet = parent.path().join("logs-not-created");
        let p = page_from(&b, Some(&not_yet), &q(Source::Edge, 10, None), SCAN_BYTES).unwrap();
        assert_eq!(texts(&p), ["buf-2", "buf-1"]);
        assert!(p.gaps.is_empty());

        let existing = log_dir();
        append(
            &existing.path().join(FILE),
            &[(3, " INFO on-disk"), (4, " INFO newest")],
        );
        let p_file = page_from(&b, Some(existing.path()), &q(Source::Edge, 1, None), SCAN_BYTES).unwrap();
        assert_eq!(texts(&p_file), ["newest"]);
        let p_gone = page_from(
            &b,
            Some(&not_yet),
            &q(Source::Edge, 10, p_file.next_cursor.as_deref()),
            SCAN_BYTES,
        )
        .unwrap();
        assert_eq!(p_gone.gaps, [Gap::Removed]);
        assert_eq!(texts(&p_gone), ["buf-2", "buf-1"]);

        // 3. Refused existing directories (loose mode, symlink, regular file) report `Unreadable`
        //    once without reading any file inside and keep in-memory buffer paging working.
        let loose = tempfile::tempdir().unwrap();
        fs::set_permissions(loose.path(), fs::Permissions::from_mode(0o755)).unwrap();
        append(&loose.path().join(FILE), &[(9, " INFO secret-in-loose-dir")]);

        let link_target = log_dir();
        append(&link_target.path().join(FILE), &[(9, " INFO secret-in-symlink")]);
        let symlink_path = parent.path().join("logs-symlink");
        std::os::unix::fs::symlink(link_target.path(), &symlink_path).unwrap();

        let file_as_dir = parent.path().join("logs-file");
        fs::write(&file_as_dir, b"not a dir").unwrap();

        for refused in [loose.path(), symlink_path.as_path(), file_as_dir.as_path()] {
            let p1 = page_from(&b, Some(refused), &q(Source::Edge, 1, None), SCAN_BYTES).unwrap();
            assert_eq!(
                texts(&p1),
                ["buf-2"],
                "refused dir {refused:?} must not read disk files"
            );
            assert_eq!(
                p1.gaps,
                [Gap::Unreadable],
                "refused dir {refused:?} must report Unreadable"
            );
            let c1 = p1.next_cursor.expect("buffer has a second line");
            let p2 = page_from(&b, Some(refused), &q(Source::Edge, 10, Some(&c1)), SCAN_BYTES).unwrap();
            assert_eq!(texts(&p2), ["buf-1"]);
            assert!(
                p2.gaps.is_empty(),
                "buffer continuation page after refused dir must not duplicate Unreadable: {:?}",
                p2.gaps
            );
            assert!(p2.next_cursor.is_none());
        }
    }
}
