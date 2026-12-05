//! A feed run on segments (decision 0003, A feed run; 0060 §4).
//!
//! 1. [`Stage`] takes the parsed entries of a download as they arrive and sorts them externally
//!    into the order of a segment. [`Collapse`] then leaves one entry per identity (the first
//!    occurrence's line, the earliest first-seen time), applies the dates a file gives its values
//!    by their text, and writes the result as a [`StagedSet`] that can be read any number of
//!    times.
//! 2. [`Join`] walks a staged set and the feed's view side by side, once. Per identity it
//!    decides what the run does (nothing, add, close, mark no longer listed, list again, an
//!    earlier first-seen time), counts it for the gates and for the run's record, and writes
//!    only the records that change to a temporary file. Nothing a reader sees has changed yet: a
//!    run the gates hold or reject drops the file and is done.
//! 3. [`DeltaWriter`] gives the new entries their ids, in (rule type, first occurrence) order
//!    from the range the run reserved, and writes the delta segment.
//!
//! [`Diff`] counts what one staged set has that another lacks: the comparison with a held run.

use std::cmp::Ordering;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use picket_rules::{Kind, RuleType};

use super::codec::{Reader, put_bytes, put_var};
use super::feed::{FeedView, PerType, type_index};
use super::fs::FsRef;
use super::record::{self, Addr, Ident, Rec, RunRef, Sect, Seen, kind_code, kind_of, type_code, type_of};
use super::segment::{SegMeta, SegWriter};
use super::sort::{Sorted, Sorter, Spool, SpoolReader, SpoolWriter, temp_name};
use super::view::Merge;
use super::{Result, corrupt, misuse};

/// Memory of the sort of a run's parsed entries (decision 0003).
const STAGE_SORT_BYTES: usize = 32 << 20;
/// Memory of each of the smaller sorts (dates, positions).
const SIDE_SORT_BYTES: usize = 8 << 20;
/// Lines of a few new redirect rules an alert quotes.
pub const SAMPLES: usize = 5;

/// One parsed entry on its way into a feed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Staged {
    pub rule_type: RuleType,
    pub kind: Kind,
    pub key: String,
    pub flags: u16,
    pub value_json: String,
    /// The line as written.
    pub raw: String,
    pub line_no: Option<u64>,
    /// The first-seen time in microseconds: the entry's own date, or the run's time.
    pub first_seen: i64,
    pub addr: Option<Addr>,
    /// The rule answers with a redirect (the `feed_redirect_added` alert counts new ones).
    pub redirect: bool,
    /// Its place among the run's parsed entries, in the order they arrived. A [`Stage`] sets
    /// it; ids of new entries follow it.
    pub seq: u64,
}

impl Staged {
    pub fn sect(&self) -> Sect {
        Sect::of(
            self.rule_type,
            self.kind,
            self.flags,
            &self.value_json,
            self.addr.is_some(),
        )
    }

    pub fn ident(&self) -> Ident<'_> {
        Ident {
            addr: self.addr.as_ref(),
            key: self.key.as_bytes(),
            rule_type: type_code(self.rule_type),
            kind: kind_code(self.kind),
            flags: self.flags,
            value: self.value_json.as_bytes(),
        }
    }

    /// The order of a segment file: section, then identity.
    fn file_order(&self, o: &Staged) -> Ordering {
        self.sect()
            .cmp(&o.sect())
            .then_with(|| self.ident().order(&o.ident()))
    }
}

// A staged entry as bytes: its section and identity first, so two records compare without
// being decoded in full.
fn put_staged(s: &Staged, out: &mut Vec<u8>) {
    let sect = s.sect();
    out.push(u8::try_from(sect.index()).unwrap_or(0));
    if sect == Sect::Addr {
        let (first, last) = s.addr.unwrap_or(([0; 16], [0; 16]));
        out.extend_from_slice(&first);
        out.extend_from_slice(&last);
    }
    put_bytes(out, s.key.as_bytes());
    out.push(type_code(s.rule_type));
    out.push(kind_code(s.kind));
    out.extend_from_slice(&s.flags.to_be_bytes());
    put_bytes(out, s.value_json.as_bytes());
    out.extend_from_slice(&s.seq.to_be_bytes());
    out.extend_from_slice(&s.first_seen.to_le_bytes());
    put_var(out, s.line_no.map_or(0, |n| n.saturating_add(1)));
    out.push(u8::from(s.redirect));
    put_bytes(out, s.raw.as_bytes());
}

/// The section and identity of an encoded staged entry, in comparison order.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct IdentBytes<'a> {
    sect: u8,
    addr: &'a [u8],
    key: &'a [u8],
    rule_type: u8,
    kind: u8,
    flags: [u8; 2],
    value: &'a [u8],
}

pub(super) fn ident_bytes<'a>(r: &mut Reader<'a>) -> Result<IdentBytes<'a>> {
    let sect = r.u8()?;
    let addr = if u64::from(sect) == Sect::Addr.index() as u64 {
        r.bytes(32)?
    } else {
        &[]
    };
    Ok(IdentBytes {
        sect,
        addr,
        key: r.len_bytes()?,
        rule_type: r.u8()?,
        kind: r.u8()?,
        flags: r.array::<2>()?,
        value: r.len_bytes()?,
    })
}

fn text(b: &[u8]) -> Result<String> {
    String::from_utf8(b.to_vec()).or_else(|_| corrupt("staged text is not UTF-8"))
}

fn get_staged(rec: &[u8]) -> Result<Staged> {
    let mut r = Reader::new(rec);
    let id = ident_bytes(&mut r)?;
    let (Some(rule_type), Some(kind)) = (type_of(id.rule_type), kind_of(id.kind)) else {
        return corrupt("unknown rule type or kind");
    };
    let addr = match id.addr.split_at_checked(16) {
        Some((first, last)) if id.addr.len() == 32 => {
            let (Ok(first), Ok(last)) = (<[u8; 16]>::try_from(first), <[u8; 16]>::try_from(last)) else {
                return corrupt("staged address is not two addresses");
            };
            Some((first, last))
        }
        _ => None,
    };
    let key = text(id.key)?;
    let value_json = text(id.value)?;
    let flags = u16::from_be_bytes(id.flags);
    let seq = u64::from_be_bytes(r.array()?);
    let first_seen = r.i64_le()?;
    let line_no = r.var()?.checked_sub(1);
    let redirect = r.u8()? != 0;
    let raw = text(r.len_bytes()?)?;
    Ok(Staged {
        rule_type,
        kind,
        key,
        flags,
        value_json,
        raw,
        line_no,
        first_seen,
        addr,
        redirect,
        seq,
    })
}

// Section and identity, then arrival: of the lines that write one rule the first comes first.
fn stage_cmp(a: &[u8], b: &[u8]) -> Ordering {
    let (mut ra, mut rb) = (Reader::new(a), Reader::new(b));
    match (ident_bytes(&mut ra), ident_bytes(&mut rb)) {
        (Ok(x), Ok(y)) => x.cmp(&y).then_with(|| match (ra.array::<8>(), rb.array::<8>()) {
            (Ok(p), Ok(q)) => p.cmp(&q),
            _ => a.cmp(b),
        }),
        // Not records this module wrote: any total order does.
        _ => a.cmp(b),
    }
}

fn bytes_cmp(a: &[u8], b: &[u8]) -> Ordering {
    a.cmp(b)
}

/// Compares two records by their leading length-prefixed text.
fn raw_cmp(a: &[u8], b: &[u8]) -> Ordering {
    match (Reader::new(a).len_bytes(), Reader::new(b).len_bytes()) {
        (Ok(x), Ok(y)) => x.cmp(y),
        _ => a.cmp(b),
    }
}

/// The parsed entries of a run, taken in the order they arrive.
pub struct Stage {
    fs: FsRef,
    staging: PathBuf,
    rows: Sorter,
    dates: Option<Sorter>,
    buf: Vec<u8>,
    seq: u64,
}

impl Stage {
    /// A stage whose temporary files go to `staging`.
    pub fn new(fs: &FsRef, staging: &Path) -> Stage {
        Stage {
            fs: fs.clone(),
            staging: staging.to_path_buf(),
            rows: Sorter::new(fs, staging, "stage", STAGE_SORT_BYTES, stage_cmp),
            dates: None,
            buf: Vec::new(),
            seq: 0,
        }
    }

    /// Adds the next parsed entry (its `seq` is set here).
    pub fn push(&mut self, s: &Staged) -> Result<()> {
        self.buf.clear();
        put_staged(s, &mut self.buf);
        // The place in arrival order, over whatever the caller left there.
        let at = {
            let mut r = Reader::new(&self.buf);
            ident_bytes(&mut r)?;
            r.pos()
        };
        if let Some(seq) = self.buf.get_mut(at..at + 8) {
            seq.copy_from_slice(&self.seq.to_be_bytes());
        }
        self.seq += 1;
        self.rows.push(&self.buf)
    }

    /// A date the file gives the value written as `raw` (`None`: one that cannot be read). It
    /// applies to every staged entry whose line is that text, the earliest date winning.
    pub fn push_date(&mut self, raw: &str, date: Option<i64>) -> Result<()> {
        let dates = self
            .dates
            .get_or_insert_with(|| Sorter::new(&self.fs, &self.staging, "sdates", SIDE_SORT_BYTES, raw_cmp));
        self.buf.clear();
        put_bytes(&mut self.buf, raw.as_bytes());
        match date {
            Some(d) => {
                self.buf.push(1);
                self.buf.extend_from_slice(&d.to_le_bytes());
            }
            None => self.buf.push(0),
        }
        dates.push(&self.buf)
    }

    /// Entries pushed so far, duplicates included.
    pub fn pushed(&self) -> u64 {
        self.seq
    }

    /// Ends the input: what is left is the collapse of duplicates, in bounded steps.
    pub fn finish(self) -> Result<Collapse> {
        let out = SpoolWriter::create(&self.fs, self.staging.join(temp_name("staged")), true)?;
        let (by_raw, dates) = match self.dates {
            Some(d) => (
                Some(Sorter::new(
                    &self.fs,
                    &self.staging,
                    "sraw",
                    SIDE_SORT_BYTES,
                    raw_cmp,
                )),
                Some(d.finish()?),
            ),
            None => (None, None),
        };
        Ok(Collapse {
            fs: self.fs,
            staging: self.staging,
            phase: Phase::Collapse {
                sorted: self.rows.finish()?,
                cur: None,
                out,
                by_raw,
                dates,
            },
            by_type: [0; 3],
            rows: 0,
            bad_dates: 0,
            buf: Vec::new(),
        })
    }
}

enum Phase {
    /// The sorted entries, one per identity.
    Collapse {
        sorted: Sorted,
        cur: Option<Staged>,
        out: SpoolWriter,
        /// (line text, position) of every entry, when the run has dates.
        by_raw: Option<Sorter>,
        dates: Option<Sorted>,
    },
    /// The dates joined to the entries by their line text.
    Dates {
        rows: Spool,
        by_raw: Sorted,
        dates: Sorted,
        /// The next (text, position) not yet matched.
        row: Option<(Vec<u8>, u64)>,
        date: Option<(Vec<u8>, Option<i64>)>,
        by_pos: Sorter,
    },
    /// The joined dates applied to the entries, in their order.
    Apply {
        rows: Spool,
        reader: SpoolReader,
        by_pos: Sorted,
        next: Option<(u64, i64)>,
        pos: u64,
        out: SpoolWriter,
    },
    Done,
}

/// The collapse of a stage's sorted entries into a [`StagedSet`].
pub struct Collapse {
    fs: FsRef,
    staging: PathBuf,
    phase: Phase,
    by_type: PerType<u64>,
    rows: u64,
    bad_dates: u64,
    buf: Vec<u8>,
}

fn pos_date(rec: &[u8]) -> Result<(u64, i64)> {
    let mut r = Reader::new(rec);
    Ok((u64::from_be_bytes(r.array()?), r.i64_le()?))
}

fn raw_pos(rec: &[u8]) -> Result<(Vec<u8>, u64)> {
    let mut r = Reader::new(rec);
    let raw = r.len_bytes()?.to_vec();
    Ok((raw, u64::from_be_bytes(r.array()?)))
}

fn raw_date(rec: &[u8]) -> Result<(Vec<u8>, Option<i64>)> {
    let mut r = Reader::new(rec);
    let raw = r.len_bytes()?.to_vec();
    let date = match r.u8()? {
        0 => None,
        _ => Some(r.i64_le()?),
    };
    Ok((raw, date))
}

impl Collapse {
    fn emit(
        out: &mut SpoolWriter,
        by_raw: Option<&mut Sorter>,
        buf: &mut Vec<u8>,
        by_type: &mut PerType<u64>,
        rows: &mut u64,
        s: &Staged,
    ) -> Result<()> {
        if let Some(by_raw) = by_raw {
            buf.clear();
            put_bytes(buf, s.raw.as_bytes());
            buf.extend_from_slice(&rows.to_be_bytes());
            by_raw.push(buf)?;
        }
        buf.clear();
        put_staged(s, buf);
        out.push(buf)?;
        by_type[type_index(s.rule_type)] += 1;
        *rows += 1;
        Ok(())
    }

    /// Works through up to `max` more entries. `Some` once the set is complete.
    pub fn step(&mut self, max: usize) -> Result<Option<StagedSet>> {
        let mut left = max.max(1);
        loop {
            match std::mem::replace(&mut self.phase, Phase::Done) {
                Phase::Collapse {
                    mut sorted,
                    mut cur,
                    mut out,
                    mut by_raw,
                    dates,
                } => {
                    let mut ended = false;
                    while left > 0 {
                        left -= 1;
                        let Some(rec) = sorted.pull()? else {
                            ended = true;
                            break;
                        };
                        let next = get_staged(rec)?;
                        match cur.as_mut() {
                            // The same rule again: the first line stands, the earliest date wins.
                            Some(c) if c.file_order(&next) == Ordering::Equal => {
                                c.first_seen = c.first_seen.min(next.first_seen);
                            }
                            _ => {
                                if let Some(done) = cur.replace(next) {
                                    Self::emit(
                                        &mut out,
                                        by_raw.as_mut(),
                                        &mut self.buf,
                                        &mut self.by_type,
                                        &mut self.rows,
                                        &done,
                                    )?;
                                }
                            }
                        }
                    }
                    if !ended {
                        self.phase = Phase::Collapse {
                            sorted,
                            cur,
                            out,
                            by_raw,
                            dates,
                        };
                        return Ok(None);
                    }
                    if let Some(done) = cur.take() {
                        Self::emit(
                            &mut out,
                            by_raw.as_mut(),
                            &mut self.buf,
                            &mut self.by_type,
                            &mut self.rows,
                            &done,
                        )?;
                    }
                    let rows = out.finish()?;
                    match (by_raw, dates) {
                        (Some(by_raw), Some(dates)) => {
                            self.phase = Phase::Dates {
                                rows,
                                by_raw: by_raw.finish()?,
                                dates,
                                row: None,
                                date: None,
                                by_pos: Sorter::new(
                                    &self.fs,
                                    &self.staging,
                                    "spos",
                                    SIDE_SORT_BYTES,
                                    bytes_cmp,
                                ),
                            };
                        }
                        _ => return Ok(Some(self.done(rows))),
                    }
                }
                Phase::Dates {
                    rows,
                    mut by_raw,
                    mut dates,
                    mut row,
                    mut date,
                    mut by_pos,
                } => {
                    let mut ended = false;
                    while left > 0 {
                        left -= 1;
                        if row.is_none() {
                            row = by_raw.pull()?.map(raw_pos).transpose()?;
                        }
                        if date.is_none() {
                            date = dates.pull()?.map(raw_date).transpose()?;
                        }
                        let (Some((raw, pos)), Some((value, when))) = (&row, &date) else {
                            ended = true;
                            break;
                        };
                        match raw.cmp(value) {
                            Ordering::Less => row = None,
                            Ordering::Greater => date = None,
                            Ordering::Equal => {
                                // Every entry written as this text, then every date of it.
                                let mut group = vec![*pos];
                                let text = raw.clone();
                                loop {
                                    row = by_raw.pull()?.map(raw_pos).transpose()?;
                                    match &row {
                                        Some((r, p)) if *r == text => group.push(*p),
                                        _ => break,
                                    }
                                }
                                let mut when = *when;
                                loop {
                                    match when {
                                        Some(d) => {
                                            for p in &group {
                                                self.buf.clear();
                                                self.buf.extend_from_slice(&p.to_be_bytes());
                                                self.buf.extend_from_slice(&d.to_le_bytes());
                                                by_pos.push(&self.buf)?;
                                            }
                                        }
                                        // A date that cannot be read is an error of its value.
                                        None => self.bad_dates += 1,
                                    }
                                    date = dates.pull()?.map(raw_date).transpose()?;
                                    match &date {
                                        Some((v, w)) if *v == text => when = *w,
                                        _ => break,
                                    }
                                }
                            }
                        }
                    }
                    if !ended {
                        self.phase = Phase::Dates {
                            rows,
                            by_raw,
                            dates,
                            row,
                            date,
                            by_pos,
                        };
                        return Ok(None);
                    }
                    if by_pos.is_empty() {
                        return Ok(Some(self.done(rows)));
                    }
                    let mut by_pos = by_pos.finish()?;
                    self.phase = Phase::Apply {
                        reader: rows.reader()?,
                        rows,
                        next: by_pos.pull()?.map(pos_date).transpose()?,
                        by_pos,
                        pos: 0,
                        out: SpoolWriter::create(&self.fs, self.staging.join(temp_name("staged")), true)?,
                    };
                }
                Phase::Apply {
                    rows,
                    mut reader,
                    mut by_pos,
                    mut next,
                    mut pos,
                    mut out,
                } => {
                    let mut ended = false;
                    while left > 0 {
                        left -= 1;
                        let Some(rec) = reader.pull()? else {
                            ended = true;
                            break;
                        };
                        let mut s = get_staged(rec)?;
                        while let Some((p, d)) = next
                            && p <= pos
                        {
                            if p == pos {
                                s.first_seen = s.first_seen.min(d);
                            }
                            next = by_pos.pull()?.map(pos_date).transpose()?;
                        }
                        self.buf.clear();
                        put_staged(&s, &mut self.buf);
                        out.push(&self.buf)?;
                        pos += 1;
                    }
                    if !ended {
                        self.phase = Phase::Apply {
                            rows,
                            reader,
                            by_pos,
                            next,
                            pos,
                            out,
                        };
                        return Ok(None);
                    }
                    drop(rows);
                    let dated = out.finish()?;
                    return Ok(Some(self.done(dated)));
                }
                Phase::Done => return misuse("a stage collapsed twice"),
            }
        }
    }

    fn done(&mut self, spool: Spool) -> StagedSet {
        StagedSet {
            spool,
            rows: self.rows,
            by_type: self.by_type,
            bad_dates: self.bad_dates,
        }
    }
}

/// The distinct entries of a run, in the order of a segment file.
pub struct StagedSet {
    spool: Spool,
    /// Distinct entries.
    pub rows: u64,
    pub by_type: PerType<u64>,
    /// Dates of staged values that could not be read.
    pub bad_dates: u64,
}

impl StagedSet {
    pub fn reader(&self) -> Result<StagedReader> {
        Ok(StagedReader {
            rd: self.spool.reader()?,
            head: None,
            primed: false,
        })
    }
}

/// A pass over a [`StagedSet`].
pub struct StagedReader {
    rd: SpoolReader,
    head: Option<Staged>,
    primed: bool,
}

impl StagedReader {
    fn prime(&mut self) -> Result<()> {
        if !self.primed {
            self.head = self.rd.pull()?.map(get_staged).transpose()?;
            self.primed = true;
        }
        Ok(())
    }

    /// The next entry without taking it.
    pub fn peek(&mut self) -> Result<Option<&Staged>> {
        self.prime()?;
        Ok(self.head.as_ref())
    }

    /// Takes the next entry.
    pub fn pull(&mut self) -> Result<Option<Staged>> {
        self.prime()?;
        self.primed = false;
        Ok(self.head.take())
    }
}

/// How a rule type's entries are kept (`feeds.md` §2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// The listing is the complete set.
    Replace,
    /// Listings add and refresh; an entry no longer listed stays until it expires.
    Aggregate,
    /// Not stored.
    Drop,
}

/// What the staged set is to the feed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Listing {
    /// The feed's whole listing (a download, a re-ingest, a held run applied). `replace_all`:
    /// read under other format settings than the entries it finds, so it replaces them in
    /// every mode.
    Full { replace_all: bool },
    /// An import: entries to add or refresh in the types the feed aggregates. It closes
    /// nothing and marks nothing.
    Import,
    /// A download a rebuild replays before the feed's newest one (0060 §5): the entries of the
    /// types the feed aggregates that the store no longer has come back. It changes no entry
    /// the store has.
    Recover,
    /// An accepted import a rebuild replays after the feed's newest listing: adds missing
    /// aggregate entries and restores `seen` / clears `dropped` for entries it lists.
    RecoverImport { seen: RunRef },
    /// No listing: the sweep that closes aggregate entries dropped at or before the cut-off
    /// of their type (microseconds).
    Expire { cutoffs: PerType<Option<i64>> },
}

impl Listing {
    fn replaces_missing(self, mode: Mode) -> bool {
        matches!(
            (self, mode),
            (Self::Full { .. }, Mode::Replace) | (Self::Full { replace_all: true }, Mode::Aggregate)
        )
    }
}

/// True when the feed's rule policy now drops a stored rule (it then goes whatever its mode).
pub type PolicyDrops = Box<dyn Fn(&Rec) -> bool + Send>;

/// What a join needs to decide.
pub struct Plan {
    /// This run, with its time.
    pub run: RunRef,
    pub modes: PerType<Mode>,
    pub listing: Listing,
    /// The original run of a replacement file being replayed during salvage. A rule
    /// absent from that file can survive only if its current life began after that run.
    pub replayed_replacement: Option<u64>,
    /// The original run of the feed's newest listing being replayed during rebuild. Salvaged
    /// aggregate entries added or refreshed after that run are not marked dropped by it.
    pub replayed_listing: Option<u64>,
    pub policy_drops: PolicyDrops,
}

/// What a run changes, counted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Changes {
    /// For the gates: staged entries the feed does not have open, and open entries absent
    /// from a listing that replaces their type.
    pub vs_added: PerType<u64>,
    pub vs_removed: PerType<u64>,
    /// What applying the run adds, closes, and newly marks dropped (`aggregate` mode).
    pub added: PerType<u64>,
    pub removed: PerType<u64>,
    pub dropped: PerType<u64>,
    /// Staged entries an import leaves out (types the feed does not aggregate).
    pub import_skipped: PerType<u64>,
    /// New entries that answer with a redirect, and the lines of the first few.
    pub redirects_added: u64,
    pub redirect_samples: Vec<String>,
    /// The store after the run: open entries, listing runs, earliest dropped marks.
    pub open: PerType<u64>,
    pub listed: PerType<Option<RunRef>>,
    pub dropped_min: PerType<Option<i64>>,
    /// Records the run writes.
    pub records: u64,
}

/// One bit per parsed entry of a rule type: is it new.
#[derive(Clone, Debug, Default)]
struct Bitmap {
    words: Vec<u64>,
}

impl Bitmap {
    fn set(&mut self, i: u64) {
        let Ok(w) = usize::try_from(i / 64) else {
            return;
        };
        if self.words.len() <= w {
            self.words.resize(w + 1, 0);
        }
        self.words[w] |= 1 << (i % 64);
    }

    /// The bitmap with the count of set bits before each word.
    fn ranks(self) -> Ranks {
        let mut before = Vec::with_capacity(self.words.len());
        let mut n = 0u64;
        for w in &self.words {
            before.push(n);
            n += u64::from(w.count_ones());
        }
        Ranks {
            words: self.words,
            before,
            ones: n,
        }
    }
}

struct Ranks {
    words: Vec<u64>,
    before: Vec<u64>,
    ones: u64,
}

impl Ranks {
    /// Set bits below position `i`.
    fn rank(&self, i: u64) -> u64 {
        let Ok(w) = usize::try_from(i / 64) else {
            return self.ones;
        };
        match (self.words.get(w), self.before.get(w)) {
            (Some(word), Some(before)) => before + u64::from((word & ((1u64 << (i % 64)) - 1)).count_ones()),
            _ => self.ones,
        }
    }
}

/// A finished join: its counts and the records it wrote.
pub struct Joined {
    pub changes: Changes,
    /// Which types this listing replaces when comparing it with a held file.
    pub count_removals: PerType<bool>,
    spool: Spool,
    new: PerType<Bitmap>,
}

impl Joined {
    /// New entries: the ids the run reserves.
    pub fn new_entries(&self) -> u64 {
        self.changes.added.iter().sum()
    }
}

const REC_OLD: u8 = 0;
const REC_NEW: u8 = 1;

/// The join of a staged set with a feed's view.
pub struct Join {
    plan: Plan,
    view: Arc<FeedView>,
    stage: Option<StagedReader>,
    sect: usize,
    merge: Option<Merge>,
    out: Option<SpoolWriter>,
    buf: Vec<u8>,
    ch: Changes,
    new: PerType<Bitmap>,
    /// New redirect rules by (rule type, arrival): the first few are the alert's samples.
    samples: Vec<(usize, u64, String)>,
}

impl Join {
    /// Starts the join of `staged` (none for an expiry sweep) with `view`.
    pub fn start(
        fs: &FsRef,
        staging: &Path,
        view: Arc<FeedView>,
        staged: Option<&StagedSet>,
        plan: Plan,
    ) -> Result<Join> {
        Ok(Join {
            stage: staged.map(StagedSet::reader).transpose()?,
            sect: 0,
            merge: None,
            out: Some(SpoolWriter::create(fs, staging.join(temp_name("changed")), true)?),
            buf: Vec::new(),
            ch: Changes {
                dropped_min: [None; 3],
                ..Changes::default()
            },
            new: Default::default(),
            samples: Vec::new(),
            plan,
            view,
        })
    }

    fn mode(&self, t: RuleType) -> Mode {
        self.plan.modes[type_index(t)]
    }

    fn write(&mut self, rec: &Rec, new_seq: Option<u64>) -> Result<()> {
        self.buf.clear();
        match new_seq {
            Some(seq) => {
                self.buf.push(REC_NEW);
                put_var(&mut self.buf, seq);
            }
            None => self.buf.push(REC_OLD),
        }
        record::encode_plain(rec, &mut self.buf);
        self.ch.records += 1;
        match self.out.as_mut() {
            Some(out) => out.push(&self.buf),
            None => misuse("a join written to after it finished"),
        }
    }

    /// An entry that stays open: its dropped mark counts for the expiry sweep.
    fn stays(&mut self, rec: &Rec) {
        if let Some(d) = rec.dropped {
            let min = &mut self.ch.dropped_min[type_index(rec.rule_type)];
            *min = Some(min.map_or(d.at, |m| m.min(d.at)));
        }
    }

    /// The named run a record last seen by "every listing" was last seen by, now that it
    /// leaves the listings.
    fn pinned_seen(&self, rec: &Rec) -> Seen {
        match rec.seen {
            Seen::Every => match self.view.listed[type_index(rec.rule_type)] {
                Some(run) => Seen::Run(run),
                None => Seen::First,
            },
            seen => seen,
        }
    }

    fn close(&mut self, mut rec: Rec) -> Result<()> {
        rec.seen = self.pinned_seen(&rec);
        rec.removed = Some(self.plan.run);
        self.ch.removed[type_index(rec.rule_type)] += 1;
        self.write(&rec, None)
    }

    /// True when `rec` was salvaged from a run strictly after the historical listing being
    /// replayed (and before this rebuild run), so replaying that earlier listing must neither
    /// mark it dropped nor overwrite its newer `seen` run.
    fn seen_after_listing(&self, rec: &Rec) -> bool {
        self.plan.replayed_listing.is_some_and(|id| {
            let last = match rec.seen {
                Seen::Run(r) => r.id,
                Seen::First => rec.first_run.id,
                Seen::Every => return false,
            };
            last > id && last < self.plan.run.id
        })
    }

    /// An open entry the stage does not hold.
    fn missing(&mut self, rec: Rec) -> Result<()> {
        if self
            .plan
            .replayed_replacement
            .is_some_and(|id| rec.first_run.id < id)
        {
            return self.close(rec);
        }
        let t = type_index(rec.rule_type);
        match self.plan.listing {
            Listing::Import | Listing::Recover | Listing::RecoverImport { .. } => {
                self.stays(&rec);
                Ok(())
            }
            Listing::Expire { cutoffs } => {
                let due = rec.dropped.zip(cutoffs[t]).is_some_and(|(d, cut)| d.at <= cut);
                if due && self.mode(rec.rule_type) == Mode::Aggregate {
                    self.close(rec)
                } else {
                    self.stays(&rec);
                    Ok(())
                }
            }
            Listing::Full { .. } => match self.mode(rec.rule_type) {
                mode if self.plan.listing.replaces_missing(mode) => {
                    self.ch.vs_removed[t] += 1;
                    self.close(rec)
                }
                Mode::Aggregate if !(self.plan.policy_drops)(&rec) => {
                    if rec.dropped.is_none() && !self.seen_after_listing(&rec) {
                        let mut marked = rec;
                        marked.seen = self.pinned_seen(&marked);
                        marked.dropped = Some(self.plan.run);
                        self.ch.dropped[t] += 1;
                        self.stays(&marked);
                        self.write(&marked, None)
                    } else {
                        self.stays(&rec);
                        Ok(())
                    }
                }
                _ => self.close(rec),
            },
        }
    }

    /// A staged entry the feed does not have open.
    fn fresh(&mut self, s: Staged) -> Result<()> {
        let t = type_index(s.rule_type);
        let mode = self.mode(s.rule_type);
        let seen = match self.plan.listing {
            Listing::Import if mode != Mode::Aggregate => {
                self.ch.import_skipped[t] += 1;
                return Ok(());
            }
            // No listing stages anything.
            Listing::Expire { .. } => return Ok(()),
            Listing::Recover | Listing::RecoverImport { .. } if mode != Mode::Aggregate => return Ok(()),
            Listing::RecoverImport { seen } => Seen::Run(seen),
            Listing::Import | Listing::Recover => Seen::First,
            // Listed by this run, which becomes the type's listing run.
            Listing::Full { .. } if mode == Mode::Aggregate => Seen::Every,
            Listing::Full { .. } => Seen::First,
        };
        self.ch.vs_added[t] += 1;
        if mode == Mode::Drop {
            // A parser does not stage a type the feed drops; one that did adds nothing.
            return Ok(());
        }
        self.ch.added[t] += 1;
        self.new[t].set(s.seq);
        if s.redirect {
            self.ch.redirects_added += 1;
            let at = self
                .samples
                .partition_point(|(st, seq, _)| (*st, *seq) < (t, s.seq));
            if at < SAMPLES {
                self.samples.insert(at, (t, s.seq, s.raw.clone()));
                self.samples.truncate(SAMPLES);
            }
        }
        let run = self.plan.run;
        let rec = Rec {
            id: 0,
            rule_type: s.rule_type,
            kind: s.kind,
            key: s.key,
            flags: s.flags,
            value_json: s.value_json,
            raw: s.raw,
            line_no: s.line_no,
            first_run: run,
            first_seen: (s.first_seen != run.at).then_some(s.first_seen),
            removed: None,
            seen,
            dropped: None,
            addr: s.addr,
        };
        self.write(&rec, Some(s.seq))
    }

    /// An open entry the stage holds too.
    fn present(&mut self, rec: Rec, s: &Staged) -> Result<()> {
        let t = type_index(rec.rule_type);
        let mode = self.mode(rec.rule_type);
        let mut next = rec.clone();
        match self.plan.listing {
            Listing::Expire { .. } | Listing::Recover => {}
            Listing::RecoverImport { .. } if mode != Mode::Aggregate => {}
            Listing::RecoverImport { seen } => {
                let older = match next.seen {
                    Seen::Every => {
                        self.view.listed[t].is_none_or(|r| r.id < seen.id || r.id == self.plan.run.id)
                    }
                    Seen::Run(r) => r.id < seen.id,
                    Seen::First => next.first_run.id < seen.id || next.first_run.id == self.plan.run.id,
                };
                if next.dropped.is_some() || older {
                    next.seen = Seen::Run(seen);
                    next.dropped = None;
                }
            }
            Listing::Import if mode != Mode::Aggregate => self.ch.import_skipped[t] += 1,
            Listing::Import => {
                next.seen = Seen::Run(self.plan.run);
                next.dropped = None;
            }
            Listing::Full { .. } => match mode {
                Mode::Aggregate => {
                    if !self.seen_after_listing(&next) {
                        next.seen = Seen::Every;
                    }
                    next.dropped = None;
                }
                Mode::Replace => {}
                Mode::Drop => return self.close(rec),
            },
        }
        let touches = !matches!(self.plan.listing, Listing::Expire { .. } | Listing::Recover)
            && !(matches!(self.plan.listing, Listing::Import | Listing::RecoverImport { .. })
                && mode != Mode::Aggregate);
        // The earliest first-seen time wins, in every mode that takes the entry.
        if touches && s.first_seen < next.first_seen_us() {
            next.first_seen = (s.first_seen != next.first_run.at).then_some(s.first_seen);
        }
        self.stays(&next);
        if next != rec {
            self.write(&next, None)?;
        }
        Ok(())
    }

    /// Works through up to `max` more entries. `Some` once the join is complete.
    pub fn step(&mut self, max: usize) -> Result<Option<Joined>> {
        let mut left = max.max(1);
        while let Some(sect) = Sect::ALL.get(self.sect).copied() {
            let mut merge = match self.merge.take() {
                Some(m) => m,
                None => Merge::streaming(&self.view.segs, sect),
            };
            loop {
                if left == 0 {
                    self.merge = Some(merge);
                    return Ok(None);
                }
                left -= 1;
                if merge.peek()?.is_some_and(|r| !r.is_open()) {
                    merge.pull()?;
                    continue;
                }
                let staged = match self.stage.as_mut() {
                    Some(st) => st.peek()?.filter(|s| s.sect() == sect),
                    None => None,
                };
                let order = match (merge.peek()?, staged) {
                    (None, None) => break,
                    (Some(_), None) => Ordering::Less,
                    (None, Some(_)) => Ordering::Greater,
                    (Some(r), Some(s)) => r.ident().order(&s.ident()),
                };
                let open = if order == Ordering::Greater {
                    None
                } else {
                    merge.pull()?
                };
                let staged = match (order, self.stage.as_mut()) {
                    (Ordering::Less, _) | (_, None) => None,
                    (_, Some(st)) => st.pull()?,
                };
                match (open, staged) {
                    (Some(r), None) => self.missing(r)?,
                    (None, Some(s)) => self.fresh(s)?,
                    (Some(r), Some(s)) => self.present(r, &s)?,
                    (None, None) => {}
                }
            }
            self.sect += 1;
        }
        // A staged entry left over is one whose section the walk has passed: out of order.
        if let Some(st) = self.stage.as_mut()
            && st.peek()?.is_some()
        {
            return misuse("staged entries out of order");
        }
        let Some(out) = self.out.take() else {
            return misuse("a join stepped after it finished");
        };
        let mut ch = std::mem::take(&mut self.ch);
        ch.listed = self.view.listed;
        for t in RuleType::ALL {
            let i = type_index(t);
            if matches!(self.plan.listing, Listing::Full { .. }) && self.plan.modes[i] == Mode::Aggregate {
                ch.listed[i] = Some(self.plan.run);
            }
            ch.open[i] = self.view.open[i]
                .saturating_add(ch.added[i])
                .saturating_sub(ch.removed[i]);
        }
        ch.redirect_samples = std::mem::take(&mut self.samples)
            .into_iter()
            .map(|(_, _, raw)| raw)
            .collect();
        Ok(Some(Joined {
            changes: ch,
            count_removals: self.plan.modes.map(|m| self.plan.listing.replaces_missing(m)),
            spool: out.finish()?,
            new: std::mem::take(&mut self.new),
        }))
    }
}

/// Writes the records of a join as a delta segment, the new entries with their ids.
pub struct DeltaWriter {
    reader: SpoolReader,
    _spool: Spool,
    writer: Option<SegWriter>,
    first_id: u64,
    /// Per rule type: the new entries before it, and its own by arrival.
    ranks: PerType<(u64, Ranks)>,
}

impl DeltaWriter {
    /// Starts the segment at `path`. `first_id` is the first id of the range reserved for the
    /// join's new entries ([`Joined::new_entries`] of them).
    pub fn start(
        fs: &FsRef,
        joined: Joined,
        first_id: u64,
        path: &Path,
        staging: &Path,
    ) -> Result<DeltaWriter> {
        // Ids go by rule type in storage order, then by arrival, as an ingest has always
        // assigned them.
        let mut ranks = joined.new.map(|bits| (0u64, bits.ranks()));
        let mut base = 0u64;
        for (before, r) in &mut ranks {
            *before = base;
            base += r.ones;
        }
        Ok(DeltaWriter {
            reader: joined.spool.reader()?,
            _spool: joined.spool,
            writer: Some(SegWriter::create(fs, path, staging)?),
            first_id,
            ranks,
        })
    }

    /// Writes up to `max` more records. `Some` when the file is complete and synced.
    pub fn step(&mut self, max: usize) -> Result<Option<SegMeta>> {
        let Some(writer) = self.writer.as_mut() else {
            return misuse("a delta stepped after it finished");
        };
        for _ in 0..max.max(1) {
            let Some(bytes) = self.reader.pull()? else {
                return match self.writer.take() {
                    Some(w) => Ok(Some(w.finish()?)),
                    None => misuse("a delta stepped after it finished"),
                };
            };
            let mut r = Reader::new(bytes);
            let seq = match r.u8()? {
                REC_OLD => None,
                REC_NEW => Some(r.var()?),
                _ => return corrupt("unknown changed-record tag"),
            };
            let mut rec = record::decode_plain(&mut r)?;
            if let Some(seq) = seq {
                let (base, ranks) = &self.ranks[type_index(rec.rule_type)];
                rec.id = self.first_id + base + ranks.rank(seq);
            }
            writer.add(&rec)?;
        }
        Ok(None)
    }
}

/// Counts what one staged set has that another lacks (the comparison with a held run): the
/// entries of `ours` not in `theirs`, and for types replaced by this listing those of `theirs` not in `ours`.
pub struct Diff {
    ours: StagedReader,
    theirs: StagedReader,
    count_removals: PerType<bool>,
    pub added: PerType<u64>,
    pub removed: PerType<u64>,
}

impl Diff {
    pub fn start(ours: &StagedSet, theirs: &StagedSet, count_removals: PerType<bool>) -> Result<Diff> {
        Ok(Diff {
            ours: ours.reader()?,
            theirs: theirs.reader()?,
            count_removals,
            added: [0; 3],
            removed: [0; 3],
        })
    }

    /// Compares up to `max` more entries; true once both sets are read.
    pub fn step(&mut self, max: usize) -> Result<bool> {
        for _ in 0..max.max(1) {
            let order = match (self.ours.peek()?, self.theirs.peek()?) {
                (None, None) => return Ok(true),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (Some(a), Some(b)) => a.file_order(b),
            };
            if order != Ordering::Greater
                && let Some(a) = self.ours.pull()?
                && order == Ordering::Less
            {
                self.added[type_index(a.rule_type)] += 1;
            }
            if order != Ordering::Less
                && let Some(b) = self.theirs.pull()?
                && order == Ordering::Greater
                && self.count_removals[type_index(b.rule_type)]
            {
                self.removed[type_index(b.rule_type)] += 1;
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use picket_rules::ip::IpRange;
    use picket_rules::name::reverse_dotted;

    use super::super::fs::MemFs;
    use super::super::record::tests::run as at_run;
    use super::super::segment::Segment;
    use super::super::segment::tests::mem;
    use super::super::view::tests::Rng;
    use super::*;

    const STAGING: &str = "/d/staging";
    const DAY: i64 = 86_400_000_000;
    const HOUR: i64 = 3_600_000_000;

    /// What makes two lines one entry.
    type Key = (u8, u8, String, u16, String);

    fn key_of(s: &Staged) -> Key {
        (
            type_code(s.rule_type),
            kind_code(s.kind),
            s.key.clone(),
            s.flags,
            s.value_json.clone(),
        )
    }

    /// A row of `feed_entries` as an ingest kept it.
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Row {
        id: u64,
        ident: Key,
        raw: String,
        line_no: Option<u64>,
        first_run: u64,
        last_seen: RunRef,
        removed_run: Option<u64>,
        first_seen_at: i64,
        dropped_at: Option<i64>,
    }

    impl Row {
        fn open(&self) -> bool {
            self.removed_run.is_none()
        }

        fn rule_type(&self) -> usize {
            usize::from(self.ident.0)
        }
    }

    /// What a parser hands an ingest: lines in file order, then dates by line text.
    #[derive(Default)]
    struct Input {
        lines: Vec<Staged>,
        dates: Vec<(String, Option<i64>)>,
    }

    struct Spec {
        run: RunRef,
        modes: PerType<Mode>,
        listing: Listing,
        /// The rule policy drops the keys whose bytes sum to this, modulo 7.
        policy: u64,
    }

    fn policy_drops(key: &str, policy: u64) -> bool {
        key.bytes().map(u64::from).sum::<u64>() % 7 == policy
    }

    /// One staged entry per identity (the first line, the earliest date), then the dates the
    /// file gives by line text. Returns the entries in arrival order and the unreadable dates.
    fn collapse(input: &Input) -> (Vec<Staged>, u64) {
        let mut out: Vec<Staged> = Vec::new();
        let mut at: BTreeMap<Key, usize> = BTreeMap::new();
        for (seq, l) in input.lines.iter().enumerate() {
            match at.get(&key_of(l)) {
                Some(i) => out[*i].first_seen = out[*i].first_seen.min(l.first_seen),
                None => {
                    at.insert(key_of(l), out.len());
                    let mut s = l.clone();
                    s.seq = seq as u64;
                    out.push(s);
                }
            }
        }
        let mut bad = 0;
        for (raw, date) in &input.dates {
            let mut any = false;
            for s in out.iter_mut().filter(|s| s.raw == *raw) {
                any = true;
                if let Some(d) = date {
                    s.first_seen = s.first_seen.min(*d);
                }
            }
            if any && date.is_none() {
                bad += 1;
            }
        }
        (out, bad)
    }

    /// The statements of an ingest (`feeds/ingest.rs` before the store), on rows in memory.
    #[derive(Clone)]
    struct Model {
        rows: Vec<Row>,
        next_id: u64,
        listed: PerType<Option<RunRef>>,
    }

    impl Model {
        fn new() -> Model {
            Model {
                rows: Vec::new(),
                next_id: 1,
                listed: [None; 3],
            }
        }

        fn run(&mut self, staged: &[Staged], spec: &Spec) -> Changes {
            let mut ch = Changes::default();
            let run = spec.run;
            let staged_keys: BTreeSet<Key> = staged.iter().map(key_of).collect();
            if matches!(spec.listing, Listing::Full { .. }) {
                let open: BTreeSet<&Key> = self.rows.iter().filter(|r| r.open()).map(|r| &r.ident).collect();
                for s in staged {
                    if !open.contains(&key_of(s)) {
                        ch.vs_added[type_index(s.rule_type)] += 1;
                    }
                }
                for r in self.rows.iter().filter(|r| r.open()) {
                    let mode = spec.modes[r.rule_type()];
                    let replaced = mode == Mode::Replace
                        || (mode == Mode::Aggregate && spec.listing == Listing::Full { replace_all: true });
                    if replaced && !staged_keys.contains(&r.ident) {
                        ch.vs_removed[r.rule_type()] += 1;
                    }
                }
            }
            for t in 0..3 {
                let mode = spec.modes[t];
                let of_type: Vec<&Staged> = staged.iter().filter(|s| type_index(s.rule_type) == t).collect();
                let replace_all = match spec.listing {
                    Listing::Expire { cutoffs } => {
                        if let Some(cut) = cutoffs[t] {
                            for r in self.rows.iter_mut().filter(|r| r.open() && r.rule_type() == t) {
                                if r.dropped_at.is_some_and(|d| d <= cut) {
                                    r.removed_run = Some(run.id);
                                    ch.removed[t] += 1;
                                }
                            }
                        }
                        continue;
                    }
                    Listing::Import if mode != Mode::Aggregate => {
                        ch.import_skipped[t] += of_type.len() as u64;
                        continue;
                    }
                    // A replayed earlier download gives back only what an aggregated type lost.
                    Listing::Recover | Listing::RecoverImport { .. } if mode != Mode::Aggregate => continue,
                    Listing::Import | Listing::Recover | Listing::RecoverImport { .. } => None,
                    Listing::Full { replace_all } => Some(replace_all),
                };
                if mode != Mode::Drop {
                    for s in &of_type {
                        let ident = key_of(s);
                        match self.rows.iter_mut().find(|r| r.open() && r.ident == ident) {
                            Some(_) if spec.listing == Listing::Recover => {}
                            Some(r) if matches!(spec.listing, Listing::RecoverImport { .. }) => {
                                if let Listing::RecoverImport { seen } = spec.listing
                                    && (r.dropped_at.is_some() || r.last_seen.id < seen.id)
                                {
                                    r.last_seen = seen;
                                    r.dropped_at = None;
                                }
                                r.first_seen_at = r.first_seen_at.min(s.first_seen);
                            }
                            Some(r) => {
                                if mode == Mode::Aggregate {
                                    r.last_seen = run;
                                    r.dropped_at = None;
                                }
                                r.first_seen_at = r.first_seen_at.min(s.first_seen);
                            }
                            None => {
                                let last_seen = match spec.listing {
                                    Listing::RecoverImport { seen } => seen,
                                    _ => run,
                                };
                                self.rows.push(Row {
                                    id: self.next_id,
                                    ident,
                                    raw: s.raw.clone(),
                                    line_no: s.line_no,
                                    first_run: run.id,
                                    last_seen,
                                    removed_run: None,
                                    first_seen_at: s.first_seen,
                                    dropped_at: None,
                                });
                                self.next_id += 1;
                                ch.added[t] += 1;
                                if s.redirect {
                                    ch.redirects_added += 1;
                                    if ch.redirect_samples.len() < SAMPLES {
                                        ch.redirect_samples.push(s.raw.clone());
                                    }
                                }
                            }
                        }
                    }
                }
                // An import is not the whole set: it closes nothing and marks nothing.
                let Some(replace_all) = replace_all else {
                    continue;
                };
                for r in self.rows.iter_mut().filter(|r| r.open() && r.rule_type() == t) {
                    if staged_keys.contains(&r.ident) {
                        continue;
                    }
                    let close = match mode {
                        Mode::Replace | Mode::Drop => true,
                        Mode::Aggregate => replace_all || policy_drops(&r.ident.2, spec.policy),
                    };
                    if close {
                        r.removed_run = Some(run.id);
                        ch.removed[t] += 1;
                    } else if r.dropped_at.is_none() {
                        r.dropped_at = Some(run.at);
                        ch.dropped[t] += 1;
                    }
                }
                if mode == Mode::Aggregate {
                    self.listed[t] = Some(run);
                }
            }
            for r in self.rows.iter().filter(|r| r.open()) {
                let t = r.rule_type();
                ch.open[t] += 1;
                if let Some(d) = r.dropped_at {
                    ch.dropped_min[t] = Some(ch.dropped_min[t].map_or(d, |m| m.min(d)));
                }
            }
            ch.listed = self.listed;
            ch
        }
    }

    /// A feed's store without its control rows: the view and the id counter.
    struct Store {
        fs: FsRef,
        mem: MemFs,
        view: Arc<FeedView>,
        next_id: u64,
        files: u64,
    }

    fn some(rng: &mut Rng, n: u64) -> usize {
        usize::try_from(1 + rng.below(n)).unwrap()
    }

    fn staged_set(fs: &FsRef, input: &Input, rng: &mut Rng) -> StagedSet {
        let mut stage = Stage::new(fs, Path::new(STAGING));
        for l in &input.lines {
            stage.push(l).unwrap();
        }
        for (raw, date) in &input.dates {
            stage.push_date(raw, *date).unwrap();
        }
        assert_eq!(stage.pushed(), input.lines.len() as u64);
        let mut collapse = stage.finish().unwrap();
        loop {
            if let Some(set) = collapse.step(some(rng, 9)).unwrap() {
                return set;
            }
        }
    }

    fn entries(set: &StagedSet) -> Vec<Staged> {
        let mut rd = set.reader().unwrap();
        let mut out = Vec::new();
        while let Some(s) = rd.pull().unwrap() {
            out.push(s);
        }
        out
    }

    impl Store {
        fn new() -> Store {
            let (fs, mem) = mem();
            fs.create_dir_all(Path::new("/d/feeds/1")).unwrap();
            Store {
                fs,
                mem,
                view: Arc::new(FeedView::empty(1, "f")),
                next_id: 1,
                files: 0,
            }
        }

        fn join(&self, set: Option<&StagedSet>, spec: &Spec, rng: &mut Rng) -> Joined {
            let policy = spec.policy;
            let plan = Plan {
                run: spec.run,
                modes: spec.modes,
                listing: spec.listing,
                replayed_replacement: None,
                replayed_listing: None,
                policy_drops: Box::new(move |r: &Rec| policy_drops(&r.key, policy)),
            };
            let mut join = Join::start(&self.fs, Path::new(STAGING), self.view.clone(), set, plan).unwrap();
            loop {
                if let Some(done) = join.step(some(rng, 9)).unwrap() {
                    return done;
                }
            }
        }

        /// What a publication does to the view: the delta joins the segments, the counts and
        /// listing runs are the join's.
        fn publish(&mut self, joined: Joined, run: RunRef, rng: &mut Rng) {
            let ch = joined.changes.clone();
            let mut view = (*self.view).clone();
            if ch.records > 0 {
                let first_id = self.next_id;
                self.next_id += joined.new_entries();
                self.files += 1;
                let path = format!("/d/feeds/1/{}.seg", self.files);
                let mut w =
                    DeltaWriter::start(&self.fs, joined, first_id, Path::new(&path), Path::new(STAGING))
                        .unwrap();
                let meta = loop {
                    if let Some(m) = w.step(some(rng, 9)).unwrap() {
                        break m;
                    }
                };
                assert_eq!(meta.records, ch.records);
                view.segs
                    .push(Segment::open(&self.fs, Path::new(&path), None).unwrap());
            }
            if view.first_run == 0 {
                view.first_run = run.id;
            }
            view.head_run = run.id;
            (view.open, view.listed, view.dropped_min) = (ch.open, ch.listed, ch.dropped_min);
            self.view = Arc::new(view);
        }

        fn records(&self) -> Vec<Rec> {
            let mut out = Vec::new();
            for sect in Sect::ALL {
                let mut m = Merge::new(&self.view.segs, sect);
                while let Some(r) = m.pull().unwrap() {
                    out.push(r);
                }
            }
            out
        }

        /// The store's entries as the rows an ingest kept.
        fn rows(&self) -> Vec<Row> {
            let mut rows: Vec<Row> = self
                .records()
                .iter()
                .map(|r| Row {
                    id: r.id,
                    ident: (
                        type_code(r.rule_type),
                        kind_code(r.kind),
                        r.key.clone(),
                        r.flags,
                        r.value_json.clone(),
                    ),
                    raw: r.raw.clone(),
                    line_no: r.line_no,
                    first_run: r.first_run.id,
                    last_seen: self.view.last_seen(r),
                    removed_run: r.removed.map(|x| x.id),
                    first_seen_at: r.first_seen_us(),
                    dropped_at: r.dropped.map(|d| d.at),
                })
                .collect();
            rows.sort_by_key(|r| r.id);
            rows
        }

        /// Nothing a run wrote for itself is left once it is done.
        fn assert_no_temp_files(&self) {
            let left: Vec<_> = self
                .mem
                .files()
                .into_iter()
                .filter(|p| p.starts_with(STAGING))
                .collect();
            assert!(left.is_empty(), "{left:?}");
        }
    }

    fn entry(rule_type: RuleType, kind: Kind, key: &str, flags: u16, value_json: &str, now: i64) -> Staged {
        let addr = (rule_type == RuleType::Ip).then(|| {
            let r = IpRange::parse(key).unwrap();
            (r.first_bytes(), r.last_bytes())
        });
        Staged {
            rule_type,
            kind,
            key: key.to_string(),
            flags,
            value_json: value_json.to_string(),
            raw: key.to_string(),
            line_no: None,
            first_seen: now,
            addr,
            redirect: value_json.contains("dnsrewrite"),
            seq: 0,
        }
    }

    fn host(name: &str, now: i64) -> Staged {
        entry(RuleType::Dns, Kind::Name, &reverse_dotted(name), 3, "{}", now)
    }

    /// A line from a small universe, so runs overlap: names, allows, redirects, text patterns
    /// that look like addresses, address rules, browser rules.
    fn line(rng: &mut Rng, now: i64) -> Staged {
        let h = rng.below(24);
        let name = reverse_dotted(&format!("h{h}.example"));
        let mut s = match rng.below(12) {
            0 | 1 => entry(
                RuleType::Ip,
                Kind::IpRange,
                &format!("10.0.{h}.0/24"),
                1,
                "{}",
                now,
            ),
            2 => entry(
                RuleType::Ip,
                Kind::IpLiteral,
                &format!("192.0.2.{h}"),
                1,
                "{}",
                now,
            ),
            3 => entry(RuleType::Dns, Kind::Name, &name, 4, "{}", now),
            4 => entry(
                RuleType::Dns,
                Kind::Name,
                &name,
                3,
                "{\"dnsrewrite\":\"192.0.2.1\"}",
                now,
            ),
            5 => entry(
                RuleType::Dns,
                Kind::Pattern,
                &format!("192.0.2.{h}"),
                3,
                "{}",
                now,
            ),
            6 | 7 => entry(
                RuleType::Browser,
                Kind::Cosmetic,
                &name,
                0,
                "{\"selector\":\".ad\"}",
                now,
            ),
            _ => entry(RuleType::Dns, Kind::Name, &name, 3, "{}", now),
        };
        // One rule has several spellings, and a file may give it a date of its own.
        s.raw = format!("{} #{}", s.key, rng.below(3));
        s.line_no = (rng.below(8) != 0).then(|| rng.below(1000));
        if rng.below(4) == 0 {
            s.first_seen = now - DAY * i64::try_from(rng.below(30)).unwrap();
        }
        s
    }

    fn mode(rng: &mut Rng) -> Mode {
        match rng.below(5) {
            0 => Mode::Drop,
            1 | 2 => Mode::Replace,
            _ => Mode::Aggregate,
        }
    }

    fn input(rng: &mut Rng, spec: &Spec) -> Input {
        let mut input = Input::default();
        if matches!(spec.listing, Listing::Expire { .. }) {
            return input;
        }
        let full = matches!(spec.listing, Listing::Full { .. });
        for _ in 0..rng.below(70) {
            let l = line(rng, spec.run.at);
            // A parser stages neither a type the feed drops nor a rule its policy drops.
            if full && spec.modes[type_index(l.rule_type)] == Mode::Drop {
                continue;
            }
            if policy_drops(&l.key, spec.policy) {
                continue;
            }
            input.lines.push(l);
        }
        if rng.below(3) == 0 {
            for _ in 0..rng.below(12) {
                let raw = match input.lines.len() as u64 {
                    0 => "absent".to_string(),
                    n if rng.below(5) != 0 => input.lines[usize::try_from(rng.below(n)).unwrap()].raw.clone(),
                    _ => "absent".to_string(),
                };
                let date =
                    (rng.below(4) != 0).then(|| spec.run.at - DAY * i64::try_from(rng.below(60)).unwrap());
                input.dates.push((raw, date));
            }
        }
        input
    }

    fn assert_counts(got: &Changes, want: &Changes, full: bool, note: &str) {
        assert_eq!(got.added, want.added, "added, {note}");
        assert_eq!(got.removed, want.removed, "removed, {note}");
        assert_eq!(got.import_skipped, want.import_skipped, "skipped, {note}");
        assert_eq!(got.redirects_added, want.redirects_added, "redirects, {note}");
        assert_eq!(got.redirect_samples, want.redirect_samples, "samples, {note}");
        assert_eq!(got.open, want.open, "open, {note}");
        assert_eq!(got.listed, want.listed, "listed, {note}");
        assert_eq!(got.dropped_min, want.dropped_min, "dropped, {note}");
        if full {
            assert_eq!(got.vs_added, want.vs_added, "gate added, {note}");
            assert_eq!(got.vs_removed, want.vs_removed, "gate removed, {note}");
        }
    }

    #[test]
    fn runs_leave_the_entries_an_ingest_always_left() {
        for seed in 1..=40u64 {
            let mut rng = Rng(seed * 6_700_417);
            let mut store = Store::new();
            let mut model = Model::new();
            let mut modes = [mode(&mut rng), mode(&mut rng), mode(&mut rng)];
            for n in 1..=14u64 {
                let run = at_run(100 + n * 2);
                for m in &mut modes {
                    if rng.below(5) == 0 {
                        *m = mode(&mut rng);
                    }
                }
                let listing = match rng.below(10) {
                    0 => Listing::Import,
                    3 => Listing::Recover,
                    4 => Listing::RecoverImport {
                        seen: at_run(100 + 1 + rng.below(n * 2)),
                    },
                    1 => Listing::Expire {
                        cutoffs: modes.map(|m| {
                            (m == Mode::Aggregate)
                                .then(|| run.at - 2 * HOUR * i64::try_from(rng.below(5)).unwrap())
                        }),
                    },
                    2 => Listing::Full { replace_all: true },
                    _ => Listing::Full { replace_all: false },
                };
                let spec = Spec {
                    run,
                    modes,
                    listing,
                    policy: rng.below(12),
                };
                let note = format!("seed {seed}, run {n}, {listing:?}, {modes:?}");
                let input = input(&mut rng, &spec);
                let (staged, bad_dates) = collapse(&input);

                let set = (!matches!(listing, Listing::Expire { .. })).then(|| {
                    let set = staged_set(&store.fs, &input, &mut rng);
                    assert_eq!(set.rows, staged.len() as u64, "{note}");
                    assert_eq!(set.bad_dates, bad_dates, "{note}");
                    let mut by_type = [0u64; 3];
                    for s in &staged {
                        by_type[type_index(s.rule_type)] += 1;
                    }
                    assert_eq!(set.by_type, by_type, "{note}");
                    let mut want = staged.clone();
                    want.sort_by(Staged::file_order);
                    assert_eq!(entries(&set), want, "{note}");
                    set
                });
                let joined = store.join(set.as_ref(), &spec, &mut rng);
                let full = matches!(listing, Listing::Full { .. });

                // One run in four is held or rejected at its gates: counted, never applied.
                if rng.below(4) == 0 {
                    let want = model.clone().run(&staged, &spec);
                    assert_counts(&joined.changes, &want, full, &note);
                    drop(joined);
                } else {
                    let want = model.run(&staged, &spec);
                    assert_counts(&joined.changes, &want, full, &note);
                    assert_eq!(joined.new_entries(), want.added.iter().sum::<u64>());
                    store.publish(joined, run, &mut rng);
                }
                drop(set);
                store.assert_no_temp_files();
                assert_eq!(store.rows(), model.rows, "{note}");
                assert_eq!(store.next_id, model.next_id, "{note}");
                // One open entry per identity, whatever the history.
                let mut open = BTreeSet::new();
                for r in store.records().iter().filter(|r| r.is_open()) {
                    assert!(open.insert((r.sect(), key_of_rec(r))), "{note}: {r:?}");
                }
            }
        }
    }

    fn key_of_rec(r: &Rec) -> Key {
        (
            type_code(r.rule_type),
            kind_code(r.kind),
            r.key.clone(),
            r.flags,
            r.value_json.clone(),
        )
    }

    #[test]
    fn new_entries_take_their_ids_by_rule_type_then_arrival() {
        let mut rng = Rng(7);
        let mut store = Store::new();
        store.next_id = 500;
        let run = at_run(9);
        let now = run.at;
        let mut again = host("b.example", now - DAY);
        again.raw = "the second spelling".to_string();
        again.line_no = Some(40);
        let mut first = host("b.example", now);
        first.line_no = Some(2);
        let input = Input {
            lines: vec![
                entry(RuleType::Browser, Kind::Cosmetic, "x.example", 0, "{}", now),
                first,
                entry(RuleType::Ip, Kind::IpRange, "10.1.0.0/16", 1, "{}", now),
                host("a.example", now),
                again,
                entry(RuleType::Ip, Kind::IpLiteral, "10.0.0.1", 1, "{}", now),
            ],
            dates: Vec::new(),
        };
        let spec = Spec {
            run,
            modes: [Mode::Replace, Mode::Aggregate, Mode::Replace],
            listing: Listing::Full { replace_all: false },
            policy: 99,
        };
        let set = staged_set(&store.fs, &input, &mut rng);
        assert_eq!((set.rows, set.by_type), (5, [2, 2, 1]));
        let joined = store.join(Some(&set), &spec, &mut rng);
        assert_eq!(joined.new_entries(), 5);
        store.publish(joined, run, &mut rng);

        let by_key: BTreeMap<String, Rec> = store.records().into_iter().map(|r| (r.key.clone(), r)).collect();
        let id = |key: &str| by_key[key].id;
        // dns in the order the lines came, then ip, then browser.
        assert_eq!(id("example.b"), 500);
        assert_eq!(id("example.a"), 501);
        assert_eq!(id("10.1.0.0/16"), 502);
        assert_eq!(id("10.0.0.1"), 503);
        assert_eq!(id("x.example"), 504);
        assert_eq!(store.next_id, 505);
        // The line written twice: the first spelling and line number, the earlier date.
        let b = &by_key["example.b"];
        assert_eq!((b.raw.as_str(), b.line_no), ("example.b", Some(2)));
        assert_eq!(b.first_seen, Some(now - DAY));
        // A replace entry was last seen by the run that added it; an aggregate entry by every
        // listing, which the view names.
        assert_eq!(b.seen, Seen::First);
        assert_eq!(by_key["10.0.0.1"].seen, Seen::Every);
        assert_eq!(store.view.listed, [None, Some(run), None]);
        assert_eq!(store.view.open, [2, 2, 1]);
    }

    #[test]
    fn an_unchanged_listing_writes_nothing() {
        let mut rng = Rng(11);
        let mut store = Store::new();
        let modes = [Mode::Aggregate, Mode::Aggregate, Mode::Replace];
        let listing = Listing::Full { replace_all: false };
        let lines = |now: i64| Input {
            lines: vec![
                host("a.example", now),
                host("b.example", now),
                entry(RuleType::Ip, Kind::IpRange, "10.1.0.0/16", 1, "{}", now),
                entry(RuleType::Browser, Kind::Cosmetic, "x.example", 0, "{}", now),
            ],
            dates: Vec::new(),
        };
        for n in [4u64, 5, 6] {
            let run = at_run(n);
            let spec = Spec {
                run,
                modes,
                listing,
                policy: 99,
            };
            let set = staged_set(&store.fs, &lines(run.at), &mut rng);
            let joined = store.join(Some(&set), &spec, &mut rng);
            // The first listing writes its entries; the ones after it only move the listing run.
            assert_eq!(joined.changes.records, if n == 4 { 4 } else { 0 });
            store.publish(joined, run, &mut rng);
            assert_eq!(store.view.segs.len(), 1);
            for r in store.records() {
                let want = if r.rule_type == RuleType::Browser {
                    at_run(4)
                } else {
                    run
                };
                assert_eq!(store.view.last_seen(&r), want);
            }
        }
    }

    #[test]
    fn a_diff_counts_what_one_listing_has_that_another_lacks() {
        for seed in 1..=10u64 {
            let mut rng = Rng(seed * 2_147_483_647);
            let now = at_run(5).at;
            let modes = [mode(&mut rng), mode(&mut rng), mode(&mut rng)];
            let (fs, mem) = mem();
            let gen_input = |rng: &mut Rng| Input {
                lines: (0..rng.below(60)).map(|_| line(rng, now)).collect(),
                dates: Vec::new(),
            };
            let (a, b) = (gen_input(&mut rng), gen_input(&mut rng));
            let (sa, sb) = (staged_set(&fs, &a, &mut rng), staged_set(&fs, &b, &mut rng));
            let mut diff = Diff::start(&sa, &sb, modes.map(|m| m == Mode::Replace)).unwrap();
            while !diff.step(some(&mut rng, 9)).unwrap() {}

            let keys = |i: &Input| -> BTreeSet<Key> { i.lines.iter().map(key_of).collect() };
            let (ka, kb) = (keys(&a), keys(&b));
            let (mut added, mut removed) = ([0u64; 3], [0u64; 3]);
            for k in ka.difference(&kb) {
                added[usize::from(k.0)] += 1;
            }
            for k in kb.difference(&ka) {
                if modes[usize::from(k.0)] == Mode::Replace {
                    removed[usize::from(k.0)] += 1;
                }
            }
            assert_eq!((diff.added, diff.removed), (added, removed), "seed {seed}");
            drop((diff, sa, sb));
            assert!(mem.files().is_empty());
        }
    }

    #[test]
    fn a_staged_entry_round_trips() {
        let mut rng = Rng(3);
        let mut buf = Vec::new();
        for seq in 0..200u64 {
            let mut s = line(&mut rng, at_run(4).at);
            s.seq = seq * 1_000_003;
            buf.clear();
            put_staged(&s, &mut buf);
            assert_eq!(get_staged(&buf).unwrap(), s);
            for cut in 0..buf.len() {
                assert!(get_staged(&buf[..cut]).is_err(), "cut at {cut}");
            }
        }
    }

    #[test]
    fn replayed_listing_and_recover_import_preserve_post_listing_state() {
        let mut store = Store::new();
        let mut rng = Rng(17);
        let modes = [Mode::Aggregate, Mode::Replace, Mode::Drop];
        // Run 2 (listing): listed.example, gone.example, refreshed.example.
        let r2 = at_run(2);
        let set2 = staged_set(
            &store.fs,
            &Input {
                lines: vec![
                    host("listed.example", r2.at),
                    host("gone.example", r2.at),
                    host("refreshed.example", r2.at),
                ],
                dates: Vec::new(),
            },
            &mut rng,
        );
        let j2 = store.join(
            Some(&set2),
            &Spec {
                run: r2,
                modes,
                listing: Listing::Full { replace_all: false },
                policy: 99,
            },
            &mut rng,
        );
        store.publish(j2, r2, &mut rng);

        // Run 3 (post-listing import): adds later.example (Seen::First at 3), refreshes
        // listed.example and refreshed.example (Seen::Run(3)).
        let r3 = at_run(3);
        let set3 = staged_set(
            &store.fs,
            &Input {
                lines: vec![
                    host("later.example", r3.at),
                    host("listed.example", r3.at),
                    host("refreshed.example", r3.at),
                ],
                dates: Vec::new(),
            },
            &mut rng,
        );
        let j3 = store.join(
            Some(&set3),
            &Spec {
                run: r3,
                modes,
                listing: Listing::Import,
                policy: 99,
            },
            &mut rng,
        );
        store.publish(j3, r3, &mut rng);

        // Rebuild run 4 replays a pre-listing recovery entry (`recreated.example`, first_run = 4),
        // then replays historical listing Run 2 with `replayed_listing: Some(2)` (only `listed.example`).
        let r4 = at_run(4);
        let pre_set = staged_set(
            &store.fs,
            &Input {
                lines: vec![host("recreated.example", r4.at)],
                dates: Vec::new(),
            },
            &mut rng,
        );
        let j_pre = store.join(
            Some(&pre_set),
            &Spec {
                run: r4,
                modes,
                listing: Listing::Recover,
                policy: 99,
            },
            &mut rng,
        );
        store.publish(j_pre, r4, &mut rng);

        let listing_set = staged_set(
            &store.fs,
            &Input {
                lines: vec![host("listed.example", r2.at)],
                dates: Vec::new(),
            },
            &mut rng,
        );
        let plan = Plan {
            run: r4,
            modes,
            listing: Listing::Full { replace_all: false },
            replayed_replacement: None,
            replayed_listing: Some(2),
            policy_drops: Box::new(|_| false),
        };
        let mut join = Join::start(
            &store.fs,
            Path::new(STAGING),
            store.view.clone(),
            Some(&listing_set),
            plan,
        )
        .unwrap();
        let done = loop {
            if let Some(d) = join.step(16).unwrap() {
                break d;
            }
        };
        store.publish(done, r4, &mut rng);
        let by_key: BTreeMap<String, Rec> = store.records().into_iter().map(|r| (r.key.clone(), r)).collect();
        // Post-listing salvaged entries keep their newer `seen` and stay undropped.
        assert_eq!(by_key["example.listed"].seen, Seen::Run(r3));
        assert_eq!(by_key["example.listed"].dropped, None);
        assert_eq!(by_key["example.refreshed"].seen, Seen::Run(r3));
        assert_eq!(by_key["example.refreshed"].dropped, None);
        assert_eq!(by_key["example.later"].seen, Seen::First);
        assert_eq!(by_key["example.later"].dropped, None);
        // Pre-listing salvaged (`gone`, Seen::Every) and recreated (`recreated`, first_run == 4) ARE dropped.
        assert_eq!(by_key["example.gone"].dropped, Some(r4));
        assert_eq!(by_key["example.recreated"].dropped, Some(r4));

        // Replaying Run 3 as `RecoverImport { seen: r3 }` restores `gone.example` if listed there,
        // without downgrading already-intact entries.
        let post_set = staged_set(
            &store.fs,
            &Input {
                lines: vec![host("gone.example", r3.at), host("listed.example", r3.at)],
                dates: Vec::new(),
            },
            &mut rng,
        );
        let j_post = store.join(
            Some(&post_set),
            &Spec {
                run: r4,
                modes,
                listing: Listing::RecoverImport { seen: r3 },
                policy: 99,
            },
            &mut rng,
        );
        assert_eq!(j_post.changes.records, 1, "only gone.example changes");
        store.publish(j_post, r4, &mut rng);
        let by_key: BTreeMap<String, Rec> = store.records().into_iter().map(|r| (r.key.clone(), r)).collect();
        assert_eq!(by_key["example.gone"].dropped, None);
        assert_eq!(by_key["example.gone"].seen, Seen::Run(r3));
        assert_eq!(by_key["example.listed"].seen, Seen::Run(r3));

        // Same-rebuild undropped `Seen::First` (`first_run == r4`) and `Seen::Every`
        // (`listed[t] == Some(r4)`) records both adopt the historical import `r3` when
        // `RecoverImport { seen: r3 }` runs under the same rebuild run `r4`.
        let mut rebuild_store = Store::new();
        let full_same = staged_set(
            &rebuild_store.fs,
            &Input {
                lines: vec![host("every-same.example", r2.at)],
                dates: Vec::new(),
            },
            &mut rng,
        );
        let j_full_same = rebuild_store.join(
            Some(&full_same),
            &Spec {
                run: r4,
                modes,
                listing: Listing::Full { replace_all: false },
                policy: 99,
            },
            &mut rng,
        );
        rebuild_store.publish(j_full_same, r4, &mut rng);
        let rec_same = staged_set(
            &rebuild_store.fs,
            &Input {
                lines: vec![host("first-same.example", r2.at)],
                dates: Vec::new(),
            },
            &mut rng,
        );
        let j_rec_same = rebuild_store.join(
            Some(&rec_same),
            &Spec {
                run: r4,
                modes,
                listing: Listing::Recover,
                policy: 99,
            },
            &mut rng,
        );
        rebuild_store.publish(j_rec_same, r4, &mut rng);
        assert_eq!(rebuild_store.view.listed[0], Some(r4));
        let pre: BTreeMap<String, Rec> = rebuild_store
            .records()
            .into_iter()
            .map(|r| (r.key.clone(), r))
            .collect();
        assert_eq!(pre["example.every-same"].seen, Seen::Every);
        assert_eq!(pre["example.every-same"].dropped, None);
        assert_eq!(pre["example.first-same"].seen, Seen::First);
        assert_eq!(pre["example.first-same"].first_run, r4);
        assert_eq!(pre["example.first-same"].dropped, None);

        let imp_same = staged_set(
            &rebuild_store.fs,
            &Input {
                lines: vec![
                    host("every-same.example", r3.at),
                    host("first-same.example", r3.at),
                ],
                dates: Vec::new(),
            },
            &mut rng,
        );
        let j_imp_same = rebuild_store.join(
            Some(&imp_same),
            &Spec {
                run: r4,
                modes,
                listing: Listing::RecoverImport { seen: r3 },
                policy: 99,
            },
            &mut rng,
        );
        assert_eq!(j_imp_same.changes.records, 2);
        rebuild_store.publish(j_imp_same, r4, &mut rng);
        let post: BTreeMap<String, Rec> = rebuild_store
            .records()
            .into_iter()
            .map(|r| (r.key.clone(), r))
            .collect();
        assert_eq!(post["example.every-same"].seen, Seen::Run(r3));
        assert_eq!(post["example.first-same"].seen, Seen::Run(r3));
    }
}
