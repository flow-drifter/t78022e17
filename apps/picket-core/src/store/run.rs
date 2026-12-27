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
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use picket_rules::admission::feed_group;
use picket_rules::badfilter::suppressor_weight;
use picket_rules::rule::Suppressor;
use picket_rules::{Kind, Rule, RuleType};

use super::codec::{Reader, put_bytes, put_var};
use super::feed::{FeedView, MatchKindCounts, PerType, type_index};
use super::fs::FsRef;
use super::place::{self, Key, Listed};
use super::record::{self, Addr, Ident, Rec, RunRef, Sect, Seen, kind_code, kind_of, type_code, type_of};
use super::segment::{SegMeta, SegWriter};
use super::sort::{Sorted, Sorter, Spool, SpoolReader, SpoolWriter, temp_name};
use super::view::Merge;
use super::{Result, StoreError, corrupt, misuse};
use crate::feeds::gates::{MAX_CONDITION_BYTES, MAX_PATTERN_BYTES};

/// Memory of the sort of a run's parsed entries (decision 0003).
const STAGE_SORT_BYTES: usize = 32 << 20;
/// Memory of each of the smaller sorts (dates, positions).
const SIDE_SORT_BYTES: usize = 8 << 20;
/// Lines of a few new redirect rules an alert quotes.
pub const SAMPLES: usize = 5;

/// When an entry was last listed, and the run that first no longer listed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observed {
    pub seen: RunRef,
    pub dropped: Option<RunRef>,
    /// The replayed file gives the entry; else only a line stored outside it does.
    pub in_file: bool,
}

impl Observed {
    /// The later of two observations of one rule; of two at the same run, one still listed.
    fn later(self, o: Observed) -> Observed {
        let later = match self.seen.id.cmp(&o.seen.id) {
            Ordering::Greater => self,
            Ordering::Less => o,
            Ordering::Equal if self.dropped.is_none() => self,
            Ordering::Equal => o,
        };
        Observed {
            in_file: self.in_file || o.in_file,
            ..later
        }
    }

    /// The bytes [`Self::put`] writes.
    const BYTES: usize = 33;

    fn put(self, out: &mut Vec<u8>) {
        out.push(if self.in_file { 2 } else { 1 });
        let dropped = self.dropped.unwrap_or(RunRef { id: 0, at: 0 });
        for r in [self.seen, dropped] {
            out.extend_from_slice(&r.id.to_le_bytes());
            out.extend_from_slice(&r.at.to_le_bytes());
        }
    }

    fn get(r: &mut Reader<'_>) -> Result<Option<Observed>> {
        let in_file = match r.u8()? {
            0 => return Ok(None),
            tag => tag == 2,
        };
        let mut run = || -> Result<RunRef> {
            Ok(RunRef {
                id: u64::from_le_bytes(r.array()?),
                at: r.i64_le()?,
            })
        };
        let (seen, dropped) = (run()?, run()?);
        Ok(Some(Observed {
            seen,
            dropped: (dropped.id != 0).then_some(dropped),
            in_file,
        }))
    }
}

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
    /// In a parser replay ([`Listing::Replay`]), when the line was last listed: every entry of
    /// one has it, and no entry of any other run.
    pub observed: Option<Observed>,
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
    match s.observed {
        Some(o) => o.put(out),
        None => out.push(0),
    }
    put_var(out, s.line_no.map_or(0, |n| n.saturating_add(1)));
    out.push(u8::from(s.redirect));
    record::encode_raw(s.kind, &s.key, &s.raw, out);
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
    let observed = Observed::get(&mut r)?;
    let line_no = r.var()?.checked_sub(1);
    let redirect = r.u8()? != 0;
    let raw = record::decode_raw(&mut r, kind, &key)?;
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
        observed,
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

fn later(a: Option<Observed>, b: Option<Observed>) -> Option<Observed> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.later(b)),
        (a, b) => a.or(b),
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

/// Collapses adjacent staged records with identical `file_order` inside a sort buffer before
/// spilling, preserving the earlier arrival (`keep`) with the earliest `first_seen` and the
/// latest observation.
fn merge_staged_dup(keep: &mut [u8], next: &[u8]) -> bool {
    let (mut ra, mut rb) = (Reader::new(keep), Reader::new(next));
    let (Ok(x), Ok(y)) = (ident_bytes(&mut ra), ident_bytes(&mut rb)) else {
        return false;
    };
    if x != y {
        return false;
    }
    let fs_a_off = ra.pos() + 8;
    let fs_b_off = rb.pos() + 8;
    if let (Some(a_bytes), Some(b_bytes)) =
        (keep.get(fs_a_off..fs_a_off + 8), next.get(fs_b_off..fs_b_off + 8))
        && let (Ok(a_arr), Ok(b_arr)) = (<[u8; 8]>::try_from(a_bytes), <[u8; 8]>::try_from(b_bytes))
    {
        let merged = i64::from_le_bytes(a_arr).min(i64::from_le_bytes(b_arr));
        keep[fs_a_off..fs_a_off + 8].copy_from_slice(&merged.to_le_bytes());
    }
    let observed = |b: &[u8], at: usize| Observed::get(&mut Reader::new(b.get(at..)?)).ok()?;
    let (a_off, b_off) = (fs_a_off + 8, fs_b_off + 8);
    if let (Some(a), Some(b)) = (observed(keep, a_off), observed(next, b_off)) {
        let mut merged = Vec::with_capacity(Observed::BYTES);
        a.later(b).put(&mut merged);
        keep[a_off..a_off + Observed::BYTES].copy_from_slice(&merged);
    }
    true
}

/// The parsed entries of a run, taken in the order they arrive.
pub struct Stage {
    fs: FsRef,
    staging: PathBuf,
    rows: Sorter,
    dates: Option<Sorter>,
    buf: Vec<u8>,
    seq: u64,
    rewrites: Listed,
}

impl Stage {
    /// A stage whose temporary files go to `staging`.
    pub fn new(fs: &FsRef, staging: &Path) -> Stage {
        Self::with_budget(fs, staging, STAGE_SORT_BYTES)
    }

    fn with_budget(fs: &FsRef, staging: &Path, budget: usize) -> Stage {
        Stage {
            fs: fs.clone(),
            staging: staging.to_path_buf(),
            rows: Sorter::new(fs, staging, "stage", budget, stage_cmp).with_dedup(merge_staged_dup),
            dates: None,
            buf: Vec::new(),
            seq: 0,
            rewrites: Listed::default(),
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
        self.rewrites.note(s);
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
                out: None,
                by_raw,
                dates,
            },
            pushed: self.seq,
            by_type: [0; 3],
            rows: 0,
            bad_dates: 0,
            outside: 0,
            rewrites: Arc::new(self.rewrites),
            buf: Vec::new(),
        })
    }
}

/// Active raw-text match being stepped through inside [`Phase::Dates`], bounded per scheduler step.
enum DateGroup {
    /// Reading all remaining dates with `text`, tracking the earliest valid timestamp.
    Dates { text: Vec<u8>, min_valid: Option<i64> },
    /// Emitting one `by_pos` update per staged row matching `text`.
    Rows { text: Vec<u8>, min_valid: Option<i64> },
}

enum Phase {
    /// The sorted entries, one per identity.
    Collapse {
        sorted: Sorted,
        cur: Option<Staged>,
        out: Option<SpoolWriter>,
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
        active: Option<DateGroup>,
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
    pushed: u64,
    by_type: PerType<u64>,
    rows: u64,
    bad_dates: u64,
    outside: u64,
    rewrites: Arc<Listed>,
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
    /// Entries pushed into the stage before duplicate collapsing.
    pub fn pushed(&self) -> u64 {
        self.pushed
    }

    /// True when the stage collected out-of-band dates (MISP) that require a second pass.
    pub fn has_dates(&self) -> bool {
        matches!(
            &self.phase,
            Phase::Collapse { dates: Some(_), .. } | Phase::Dates { .. } | Phase::Apply { .. }
        )
    }

    /// True when streaming directly into `Join` is bounded at or below the materialized collapse
    /// path's peak scratch for any duplicate distribution:
    ///
    /// - Empty head (`existing_head_bytes == 0`): `Join` writes no close records, so streaming
    ///   walks the same sort runs as `Collapse` while writing compact `changed-*.tmp` records
    ///   directly without materializing `staged-*.tmp`.
    /// - At most one spilled run (`spilled_runs() <= 1`): because [`Stage`] deduplicates inside
    ///   each sort buffer before spilling (keeping the oldest `seq`), a single spilled run holds
    ///   only distinct surviving identities whose on-disk size never exceeds the collapsed
    ///   `staged-*.tmp` spool even when the existing head is arbitrarily large.
    ///
    /// Multi-run spills (`spilled_runs() >= 2`) over a non-empty head fall back to materialized
    /// collapse so cross-run duplicates are collapsed and sort runs are unlinked before `Join`
    /// writes close records for the existing head.
    pub fn should_stream_for_head(&self, existing_head_bytes: u64) -> bool {
        let Phase::Collapse {
            sorted,
            cur: None,
            out: None,
            by_raw: None,
            dates: None,
        } = &self.phase
        else {
            return false;
        };
        existing_head_bytes == 0 || sorted.spilled_runs() <= 1
    }

    /// Turns an unstarted, dateless collapse into a streaming iterator for [`Join::start_streaming`],
    /// avoiding materializing a `staged-*.tmp` spool when the staged set need not be re-read.
    /// Returns `Err(Box::new(self))` when the collapse cannot stream (for example, it holds MISP dates).
    pub fn try_into_stream(self) -> std::result::Result<CollapseStream, Box<Self>> {
        match self.phase {
            Phase::Collapse {
                sorted,
                cur: None,
                out: None,
                by_raw: None,
                dates: None,
            } => Ok(CollapseStream {
                sorted,
                cur: None,
                pending: None,
                head: None,
                done: false,
                by_type: [0; 3],
                rewrites: self.rewrites,
            }),
            _ => Err(Box::new(self)),
        }
    }

    fn emit(
        out: &mut SpoolWriter,
        by_raw: Option<&mut Sorter>,
        buf: &mut Vec<u8>,
        by_type: &mut PerType<u64>,
        rows: &mut u64,
        outside: &mut u64,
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
        *outside += u64::from(s.observed.is_some_and(|o| !o.in_file));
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
                    out,
                    mut by_raw,
                    dates,
                } => {
                    let mut out = match out {
                        Some(w) => w,
                        None => SpoolWriter::create(&self.fs, self.staging.join(temp_name("staged")), true)?,
                    };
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
                                c.observed = later(c.observed, next.observed);
                            }
                            _ => {
                                if let Some(done) = cur.replace(next) {
                                    Self::emit(
                                        &mut out,
                                        by_raw.as_mut(),
                                        &mut self.buf,
                                        &mut self.by_type,
                                        &mut self.rows,
                                        &mut self.outside,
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
                            out: Some(out),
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
                            &mut self.outside,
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
                                active: None,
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
                    mut active,
                    mut by_pos,
                } => {
                    let mut ended = false;
                    while left > 0 {
                        left -= 1;
                        match active.take() {
                            Some(DateGroup::Dates { text, mut min_valid }) => {
                                if date.is_none() {
                                    date = dates.pull()?.map(raw_date).transpose()?;
                                }
                                match &date {
                                    Some((v, w)) if *v == text => {
                                        match *w {
                                            Some(d) => min_valid = Some(min_valid.map_or(d, |m| m.min(d))),
                                            // A date that cannot be read is an error of its value.
                                            None => self.bad_dates += 1,
                                        }
                                        date = None;
                                        active = Some(DateGroup::Dates { text, min_valid });
                                    }
                                    _ => {
                                        active = Some(DateGroup::Rows { text, min_valid });
                                    }
                                }
                            }
                            Some(DateGroup::Rows { text, min_valid }) => {
                                if row.is_none() {
                                    row = by_raw.pull()?.map(raw_pos).transpose()?;
                                }
                                match &row {
                                    Some((r, p)) if *r == text => {
                                        if let Some(d) = min_valid {
                                            self.buf.clear();
                                            self.buf.extend_from_slice(&p.to_be_bytes());
                                            self.buf.extend_from_slice(&d.to_le_bytes());
                                            by_pos.push(&self.buf)?;
                                        }
                                        row = None;
                                        active = Some(DateGroup::Rows { text, min_valid });
                                    }
                                    _ => {}
                                }
                            }
                            None => {
                                if row.is_none() {
                                    row = by_raw.pull()?.map(raw_pos).transpose()?;
                                }
                                if date.is_none() {
                                    date = dates.pull()?.map(raw_date).transpose()?;
                                }
                                let (Some((raw, _)), Some((value, when))) = (&row, &date) else {
                                    ended = true;
                                    break;
                                };
                                match raw.cmp(value) {
                                    Ordering::Less => row = None,
                                    Ordering::Greater => date = None,
                                    Ordering::Equal => {
                                        // Reduce every date for this raw text to its earliest valid
                                        // date and invalid-date count first, then emit one update
                                        // per matching position — one record per budget unit.
                                        let text = raw.clone();
                                        let min_valid = match *when {
                                            Some(d) => Some(d),
                                            None => {
                                                self.bad_dates += 1;
                                                None
                                            }
                                        };
                                        date = None;
                                        active = Some(DateGroup::Dates { text, min_valid });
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
                            active,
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
            outside: self.outside,
            rewrites: self.rewrites.clone(),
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
    /// Entries of a parser replay its file does not give ([`Observed::in_file`]).
    pub outside: u64,
    /// Its `$dnsrewrite` rules, with their lines.
    rewrites: Arc<Listed>,
}

impl StagedSet {
    pub fn reader(&self) -> Result<StagedReader> {
        Ok(StagedReader {
            rd: self.spool.reader()?,
            head: None,
            primed: false,
            rewrites: self.rewrites.clone(),
        })
    }
}

/// A pass over a [`StagedSet`].
pub struct StagedReader {
    rd: SpoolReader,
    head: Option<Staged>,
    primed: bool,
    rewrites: Arc<Listed>,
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

/// Streaming duplicate-collapsing pass over a [`Stage`]'s sorted runs, fed straight into [`Join`]
/// without materializing a `staged-*.tmp` spool.
pub struct CollapseStream {
    sorted: Sorted,
    cur: Option<Staged>,
    pending: Option<Staged>,
    head: Option<Staged>,
    done: bool,
    by_type: PerType<u64>,
    rewrites: Arc<Listed>,
}

impl CollapseStream {
    /// Advances at most `*left` sorted input records toward the next collapsed entry.
    /// Returns `Ok(true)` once `self.head` is ready or the stream reached EOF, or `Ok(false)` if
    /// the step budget expired mid-duplicate-group.
    fn step_prime(&mut self, left: &mut usize) -> Result<bool> {
        while self.head.is_none() && !self.done {
            if self.cur.is_none() {
                if let Some(p) = self.pending.take() {
                    self.cur = Some(p);
                } else {
                    if *left == 0 {
                        return Ok(false);
                    }
                    *left -= 1;
                    match self.sorted.pull()? {
                        Some(rec) => self.cur = Some(get_staged(rec)?),
                        None => {
                            self.done = true;
                            return Ok(true);
                        }
                    }
                }
            }
            if *left == 0 {
                return Ok(false);
            }
            *left -= 1;
            match self.sorted.pull()? {
                Some(rec) => {
                    let next = get_staged(rec)?;
                    if let Some(cur) = self.cur.as_mut()
                        && cur.file_order(&next) == Ordering::Equal
                    {
                        cur.first_seen = cur.first_seen.min(next.first_seen);
                    } else if let Some(done) = self.cur.take() {
                        self.pending = Some(next);
                        self.by_type[type_index(done.rule_type)] += 1;
                        self.head = Some(done);
                        return Ok(true);
                    }
                }
                None => {
                    self.done = true;
                    if let Some(done) = self.cur.take() {
                        self.by_type[type_index(done.rule_type)] += 1;
                        self.head = Some(done);
                    }
                    return Ok(true);
                }
            }
        }
        Ok(true)
    }

    fn peek_ready(&self) -> Option<&Staged> {
        self.head.as_ref()
    }

    fn pull_ready(&mut self) -> Option<Staged> {
        self.head.take()
    }

    fn by_type(&self) -> PerType<u64> {
        self.by_type
    }
}

enum StagedInput {
    Spool(Box<StagedReader>, PerType<u64>),
    Stream(Box<CollapseStream>),
}

impl StagedInput {
    fn step_prime(&mut self, left: &mut usize) -> Result<bool> {
        match self {
            StagedInput::Spool(rd, _) => {
                rd.prime().map_err(StoreError::scratch)?;
                Ok(true)
            }
            StagedInput::Stream(st) => st.step_prime(left).map_err(StoreError::scratch),
        }
    }

    fn peek_ready(&self) -> Option<&Staged> {
        match self {
            StagedInput::Spool(rd, _) => rd.head.as_ref(),
            StagedInput::Stream(st) => st.peek_ready(),
        }
    }

    fn pull_ready(&mut self) -> Option<Staged> {
        match self {
            StagedInput::Spool(rd, _) => {
                rd.primed = false;
                rd.head.take()
            }
            StagedInput::Stream(st) => st.pull_ready(),
        }
    }

    fn rewrites(&self) -> &Listed {
        match self {
            StagedInput::Spool(set, _) => &set.rewrites,
            StagedInput::Stream(st) => &st.rewrites,
        }
    }

    fn by_type(&self) -> PerType<u64> {
        match self {
            StagedInput::Spool(_, counts) => *counts,
            StagedInput::Stream(st) => st.by_type(),
        }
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
    /// The feed's accepted file read again by another parser version. Its source listed nothing
    /// new, so the listing runs, last-seen runs and dropped marks stay as they were.
    Replay(Replay),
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

/// The file a parser replay reads again ([`Listing::Replay`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Replay {
    /// The run that read the file from its source. `None` for a feed that has only imports:
    /// there is no file, and only stored lines are read again.
    pub observed: Option<RunRef>,
    /// The types that were in aggregate mode when the entries were stored. In the others every
    /// entry is one of the file's.
    pub was_aggregate: PerType<bool>,
    /// The feed's format settings changed too, so the file replaces the entries in every mode,
    /// as [`Listing::Full`] does.
    pub replace_all: bool,
}

impl Replay {
    /// True for an entry the replayed file lists, which nothing has listed or dropped since.
    fn listed_by(&self, o: Observed) -> bool {
        o.dropped.is_none() && self.observed.is_some_and(|file| file.id == o.seen.id)
    }

    /// True when the file is what `rec` of `view` stands for: its last listing, not dropped
    /// since. If the new parse does not give it any more, its interpretation is superseded.
    pub fn owns(&self, view: &FeedView, rec: &Rec) -> bool {
        self.observed.is_some_and(|o| {
            self.replace_all
                || !self.was_aggregate[type_index(rec.rule_type)]
                || (rec.dropped.is_none() && view.last_seen(rec).id == o.id)
        })
    }
}

/// What the current parser makes of the line a stored entry keeps.
pub enum LineCheck {
    /// The same entry.
    Same,
    /// Another entry in its place.
    Superseded(Box<Staged>),
    /// The line cannot tell: the entry stays, and is counted.
    Unknown,
}

/// Checks an entry the replayed file does not account for by its own line. It answers the same
/// each time it is asked about a record: once to stage the replacement, once in the join.
pub type StoredLine = Arc<dyn Fn(&Rec) -> LineCheck + Send + Sync>;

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
    /// Checks the entries the run does not list, where some may be another parser version's. A
    /// [`Listing::Replay`] replaces the ones their lines supersede; any run counts the others
    /// ([`Changes::unaccounted`]).
    pub stored_line: Option<StoredLine>,
    /// An entry marked dropped after this ([`crate::clock::Clock::wrong_after`], in microseconds) was
    /// marked while the clock ran ahead. It is marked again with this run, or it would stay that much
    /// longer.
    pub wrong_after: i64,
}

/// What a rule's conditions count at least. A build keeps an entry of some 135 bytes for each name with a
/// condition, however short that is, and it adds up over the feeds of a bundle.
const MIN_CONDITION_BYTES: u64 = 8;

/// What a feed's DNS and IP entries ask of a build, which holds them in memory.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Load {
    /// The most rules at one key of a section, and the line of one.
    pub at_one_key: (u64, String),
    /// Rules for IP addresses and ranges.
    pub addresses: u64,
    /// Those for IPv6.
    pub addresses_v6: u64,
    /// The most of those for IPv4 that start in one network of a first octet, and the octet.
    pub in_one_net: (u64, u8),
    /// Bytes of the rules that a build reads all at once, with their options: patterns, regular
    /// expressions and the `$badfilter` rules for names and patterns
    /// ([`crate::entries::Special::Patterns`]).
    pub pattern_bytes: u64,
    /// The rules for patterns that a build reads all at once, `$badfilter` rules included, but for the
    /// exceptions that act through the blocks of their feed in a block bundle. Other bundles read those too.
    pub patterns: u64,
    /// Bytes of the rules' conditions ([`record::condition_bytes`]): the names, clients and tags they
    /// list, at least [`MIN_CONDITION_BYTES`] for each rule.
    pub condition_bytes: u64,
    /// The most names, record types, clients and tags in the conditions of rules that one lookup goes through:
    /// those at one key, or for patterns of one [`feed_group`]. With the line of one.
    pub values_together: (u64, String),
    /// Conditions that `$badfilter` rules leave in the rules they cancel for some queries only
    /// ([`picket_rules::badfilter::suppressor_weight`]), and the line of one at the key with the most. Each rule
    /// at the key takes a copy of each, whether it is the one that is cancelled or not.
    pub badfilter_copies: (u64, String),
    /// Exceptions with `$dnsrewrite` for patterns that nearly every name runs, and the line of one. No others
    /// count: those of a block bundle act through the blocks of their feed.
    pub answers_for_most: (u64, String),
    /// The most of them for patterns of another [`feed_group`], and the line of one.
    pub answers_alike: (u64, String),
}

/// Sets `most` to `n` with `line`, if it is more.
fn raise(most: &mut (u64, String), n: u64, line: &str) {
    if n > most.0 {
        *most = (n, line.to_string());
    }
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
    /// The store after the run: open entries, match-kind counts, listing runs, earliest dropped marks.
    pub open: PerType<u64>,
    pub by_kind: MatchKindCounts,
    pub listed: PerType<Option<RunRef>>,
    pub dropped_min: PerType<Option<i64>>,
    pub load: Load,
    /// Aggregate entries that stay though the run does not list them and the current parser does
    /// not make them of their line. They may still be what an earlier parser version made. The
    /// lines of the first few.
    ///
    /// Counted only with a [`Plan::stored_line`].
    pub unaccounted: PerType<u64>,
    pub unaccounted_samples: Vec<String>,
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
    /// Distinct staged entries consumed by the join, per rule type.
    pub staged_by_type: PerType<u64>,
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

    /// The entries the join adds and closes, in the order of the segments.
    pub fn changed(&self) -> Result<Changed> {
        Ok(Changed(self.spool.reader()?))
    }
}

/// [`Joined::changed`].
pub struct Changed(SpoolReader);

impl Changed {
    /// The next entry the join adds (`true`) or closes.
    pub fn pull(&mut self) -> Result<Option<(Rec, bool)>> {
        while let Some(bytes) = self.0.pull()? {
            let (seq, rec) = get_changed(bytes)?;
            if seq.is_some() || !rec.is_open() {
                return Ok(Some((rec, seq.is_some())));
            }
        }
        Ok(None)
    }
}

/// A record a join wrote, and the place of a new one.
fn get_changed(bytes: &[u8]) -> Result<(Option<u64>, Rec)> {
    let mut r = Reader::new(bytes);
    let seq = match r.u8()? {
        REC_OLD => None,
        REC_NEW => Some(r.var()?),
        _ => return corrupt("unknown changed-record tag"),
    };
    Ok((seq, record::decode_plain(&mut r)?))
}

const REC_OLD: u8 = 0;
const REC_NEW: u8 = 1;

/// The join of a staged set with a feed's view.
pub struct Join {
    plan: Plan,
    view: Arc<FeedView>,
    stage: Option<StagedInput>,
    sect: usize,
    merge: Option<Merge>,
    out: Option<SpoolWriter>,
    buf: Vec<u8>,
    ch: Changes,
    new: PerType<Bitmap>,
    /// New redirect rules by (rule type, arrival): the first few are the alert's samples.
    samples: Vec<(usize, u64, String)>,
    /// Where the file has the rewrites whose places are wrong ([`place::moves`]).
    moves: HashMap<Key, i64>,
    /// The entries that stayed at the last key: a section's come in the order of their keys.
    at_key: AtKey,
    /// The patterns that stayed and have conditions, or are exceptions with `$dnsrewrite`, by their [`feed_group`].
    alike: HashMap<Option<Box<[u8]>>, Alike>,
    /// The most copies of `$badfilter` conditions at one key.
    most_copies: u64,
    /// The first octet of the last IPv4 address, and how many have it so far: they come in order.
    at_net: (u8, u64),
}

/// Patterns of one group.
#[derive(Default)]
struct Alike {
    /// The exceptions with `$dnsrewrite`.
    answers: u64,
    /// What their conditions list.
    values: u64,
}

/// The entries at one key, as far as the walk has come.
#[derive(Default)]
struct AtKey {
    key: String,
    n: u64,
    /// They are the most of any key so far.
    most: bool,
    work: KeyWork,
}

/// What the entries at one key make a lookup go through. Plain ones are not counted.
#[derive(Default)]
struct KeyWork {
    /// What their conditions list, but for patterns ([`Alike`]).
    values: u64,
    /// The rules that a `$badfilter` rule can cancel, and the conditions of those that do for some queries.
    targets: u64,
    suppressors: u64,
    /// The copies those rules take, and the line of one that cancels.
    copies: (u64, String),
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
        let stage = match staged {
            Some(s) => Some(StagedInput::Spool(
                Box::new(s.reader().map_err(StoreError::scratch)?),
                s.by_type,
            )),
            None => None,
        };
        Self::with_input(fs, staging, view, stage, plan)
    }

    /// Starts the join streaming collapsed entries directly from `stream` without a `staged` spool.
    pub fn start_streaming(
        fs: &FsRef,
        staging: &Path,
        view: Arc<FeedView>,
        stream: CollapseStream,
        plan: Plan,
    ) -> Result<Join> {
        Self::with_input(
            fs,
            staging,
            view,
            Some(StagedInput::Stream(Box::new(stream))),
            plan,
        )
    }

    fn with_input(
        fs: &FsRef,
        staging: &Path,
        view: Arc<FeedView>,
        stage: Option<StagedInput>,
        plan: Plan,
    ) -> Result<Join> {
        let moves = match (&stage, plan.listing) {
            (
                Some(st),
                Listing::Full { .. }
                | Listing::Replay(Replay {
                    observed: Some(_), ..
                }),
            ) => place::moves(&view.segs, st.rewrites())?,
            // An import's lines are those of another file.
            _ => HashMap::new(),
        };
        Ok(Join {
            stage,
            sect: 0,
            merge: None,
            out: Some(
                SpoolWriter::create(fs, staging.join(temp_name("changed")), true)
                    .map_err(StoreError::scratch)?,
            ),
            buf: Vec::new(),
            ch: Changes {
                dropped_min: [None; 3],
                ..Changes::default()
            },
            new: Default::default(),
            samples: Vec::new(),
            moves,
            at_key: AtKey::default(),
            alike: HashMap::new(),
            most_copies: 0,
            at_net: (0, 0),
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
            Some(out) => out.push(&self.buf).map_err(StoreError::scratch),
            None => misuse("a join written to after it finished"),
        }
    }

    /// An entry that stays open: its dropped mark counts for the expiry sweep, and it counts for the
    /// match kinds and the feed's load.
    fn stays(&mut self, rec: &Rec) {
        self.ch.by_kind.add_rec(rec);
        if rec.rule_type != RuleType::Browser {
            self.loads(rec);
        }
        if let Some(d) = rec.dropped {
            let min = &mut self.ch.dropped_min[type_index(rec.rule_type)];
            *min = Some(min.map_or(d.at, |m| m.min(d.at)));
        }
    }

    fn loads(&mut self, rec: &Rec) {
        // Nearly every rule is a plain one: a name without conditions, which allows nothing.
        let plain = self.sect == Sect::Plain.index();
        if let Some((first, _)) = rec.addr {
            self.address(first);
        }
        if rec.kind.is_pattern() || (rec.kind == Kind::Badfilter && rec.addr.is_none()) {
            self.ch.load.pattern_bytes += (rec.key.len() + rec.value_json.len()) as u64;
        }
        if self.at_key.key != rec.key {
            self.at_key.key.clone_from(&rec.key);
            (self.at_key.n, self.at_key.most) = (0, false);
            if !plain {
                self.at_key.work = KeyWork::default();
            }
        }
        self.at_key.n += 1;
        let (most, line) = &mut self.ch.load.at_one_key;
        if self.at_key.n > *most {
            *most = self.at_key.n;
            if !std::mem::replace(&mut self.at_key.most, true) {
                line.clone_from(&rec.raw);
            }
        }
        if plain {
            return;
        }
        let conditions = record::condition_bytes(&rec.value_json);
        if let Some(bytes) = conditions {
            self.ch.load.condition_bytes += (bytes as u64).max(MIN_CONDITION_BYTES);
        }
        let answers = rec.allows() && record::has_dnsrewrite(&rec.value_json);
        self.ch.load.patterns += u64::from(rec.for_pattern() && (!rec.allows() || answers));
        if rec.kind != Kind::Badfilter {
            self.at_key.work.targets += 1;
            self.copied(self.at_key.work.suppressors);
        }
        // With more text than this the update is refused, whatever the rest is.
        let within = self.ch.load.condition_bytes <= MAX_CONDITION_BYTES
            && self.ch.load.pattern_bytes <= MAX_PATTERN_BYTES;
        if within && (conditions.is_some() || answers) {
            self.lookup_work(rec);
        }
    }

    /// Counts a rule for the addresses from `first` on.
    fn address(&mut self, first: [u8; 16]) {
        let load = &mut self.ch.load;
        load.addresses += 1;
        let Some(first) = std::net::Ipv6Addr::from(first).to_ipv4_mapped() else {
            load.addresses_v6 += 1;
            return;
        };
        let [net, ..] = first.octets();
        self.at_net = match self.at_net {
            (last, n) if last == net => (net, n + 1),
            _ => (net, 1),
        };
        if self.at_net.1 > load.in_one_net.0 {
            load.in_one_net = (self.at_net.1, net);
        }
    }

    /// Counts `n` more copies of `$badfilter` conditions at the key.
    fn copied(&mut self, n: u64) {
        let (total, line) = &mut self.ch.load.badfilter_copies;
        *total += n;
        let (copies, cancels) = &mut self.at_key.work.copies;
        *copies += n;
        if *copies > self.most_copies {
            self.most_copies = *copies;
            line.clone_from(cancels);
        }
    }

    /// Counts what `rec`, a rule with conditions or an exception with `$dnsrewrite`, makes lookups do.
    fn lookup_work(&mut self, rec: &Rec) {
        let (rule_type, kind) = (rec.rule_type.as_str(), rec.kind.as_str());
        let Ok(rule) = Rule::from_stored(rule_type, kind, &rec.key, rec.flags, &rec.value_json) else {
            return;
        };
        if rule.is_badfilter() {
            let suppressor = Suppressor::of(&rule);
            if !suppressor.is_unconditional() {
                let weight = suppressor_weight(&suppressor);
                self.at_key.work.suppressors += weight;
                self.at_key.work.copies.1.clone_from(&rec.raw);
                // The rule it cancels can be a plain one, which is in another section.
                self.copied(weight * (self.at_key.work.targets + 1));
            }
            // One with an answer is a rule too.
            if !rule.is_rewrite() {
                return;
            }
        }
        let load = &mut self.ch.load;
        let values = rule.spec.listed_values() as u64;
        let Some(spec) = rule.pattern_spec() else {
            self.at_key.work.values += values;
            raise(&mut load.values_together, self.at_key.work.values, &rec.raw);
            return;
        };
        if !spec.takes_place() {
            return;
        }
        let group = feed_group(&spec).map(Box::from);
        let answers = match group {
            Some(_) => &mut load.answers_alike,
            None => &mut load.answers_for_most,
        };
        let alike = self.alike.entry(group).or_default();
        alike.values += values;
        raise(&mut load.values_together, alike.values, &rec.raw);
        if rule.is_exception() && rule.is_rewrite() {
            alike.answers += 1;
            raise(answers, alike.answers, &rec.raw);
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

    /// An entry the run leaves as it is without listing it.
    fn kept(&mut self, rec: &Rec) {
        let line = self.plan.stored_line.as_ref();
        if self.mode(rec.rule_type) == Mode::Aggregate
            && line.is_some_and(|check| !matches!(check(rec), LineCheck::Same))
        {
            self.unaccounted(rec);
        }
        self.stays(rec);
    }

    fn unaccounted(&mut self, rec: &Rec) {
        self.ch.unaccounted[type_index(rec.rule_type)] += 1;
        if self.ch.unaccounted_samples.len() < SAMPLES {
            self.ch.unaccounted_samples.push(rec.raw.clone());
        }
    }

    /// An open entry a replayed file does not give any more.
    fn missing_from_replay(&mut self, replay: Replay, rec: Rec) -> Result<()> {
        let t = type_index(rec.rule_type);
        let mode = self.mode(rec.rule_type);
        let has_file = replay.observed.is_some();
        if has_file && (mode == Mode::Drop || (self.plan.policy_drops)(&rec)) {
            return self.close(rec);
        }
        if (has_file && mode == Mode::Replace) || replay.owns(&self.view, &rec) {
            self.ch.vs_removed[t] += 1;
            return self.close(rec);
        }
        let line = self.plan.stored_line.as_ref();
        match line.map_or(LineCheck::Unknown, |check| check(&rec)) {
            LineCheck::Superseded(_) => {
                self.ch.vs_removed[t] += 1;
                return self.close(rec);
            }
            LineCheck::Unknown => self.unaccounted(&rec),
            LineCheck::Same => {}
        }
        self.stays(&rec);
        Ok(())
    }

    /// Whether an entry was marked dropped while the clock ran ahead ([`Plan::wrong_after`]).
    fn marked_ahead(&self, rec: &Rec) -> bool {
        rec.dropped.is_some_and(|d| d.at > self.plan.wrong_after)
    }

    fn mark_again(&mut self, mut rec: Rec) -> Result<()> {
        rec.dropped = Some(self.plan.run);
        self.kept(&rec);
        self.write(&rec, None)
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
                self.kept(&rec);
                Ok(())
            }
            Listing::Replay(replay) => self.missing_from_replay(replay, rec),
            Listing::Expire { cutoffs } => {
                let due = rec.dropped.zip(cutoffs[t]).is_some_and(|(d, cut)| d.at <= cut);
                if self.marked_ahead(&rec) {
                    self.mark_again(rec)
                } else if due && self.mode(rec.rule_type) == Mode::Aggregate {
                    self.close(rec)
                } else {
                    self.kept(&rec);
                    Ok(())
                }
            }
            Listing::Full { .. } => match self.mode(rec.rule_type) {
                mode if self.plan.listing.replaces_missing(mode) => {
                    self.ch.vs_removed[t] += 1;
                    self.close(rec)
                }
                Mode::Aggregate if !(self.plan.policy_drops)(&rec) => {
                    if self.marked_ahead(&rec) {
                        self.mark_again(rec)
                    } else if rec.dropped.is_none() && !self.seen_after_listing(&rec) {
                        let mut marked = rec;
                        marked.seen = self.pinned_seen(&marked);
                        marked.dropped = Some(self.plan.run);
                        self.ch.dropped[t] += 1;
                        self.kept(&marked);
                        self.write(&marked, None)
                    } else {
                        self.kept(&rec);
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
            Listing::Replay(replay) => match s.observed {
                Some(o) if mode == Mode::Aggregate && replay.listed_by(o) => Seen::Every,
                Some(o) => Seen::Run(o.seen),
                None => Seen::First,
            },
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
        let mut rec = Rec {
            id: 0,
            rule_type: s.rule_type,
            kind: s.kind,
            key: s.key,
            flags: s.flags,
            value_json: s.value_json,
            raw: s.raw,
            line_no: s.line_no,
            place: None,
            first_run: run,
            first_seen: (s.first_seen != run.at).then_some(s.first_seen),
            removed: None,
            seen,
            dropped: s.observed.and_then(|o| o.dropped),
            addr: s.addr,
        };
        rec.place = self.moved_to(&rec);
        self.stays(&rec);
        self.write(&rec, Some(s.seq))
    }

    /// The place the file gives a rewrite, when it isn't the one it has.
    fn moved_to(&self, rec: &Rec) -> Option<i64> {
        if self.moves.is_empty() || !record::has_dnsrewrite(&rec.value_json) {
            return None;
        }
        self.moves.get(&place::key_of(&rec.ident())).copied()
    }

    /// An open entry `rec` that goes to another place, and is otherwise `next` after the run. It is
    /// closed and added again, so that this run changes the feed and earlier ones keep their order.
    fn moved(&mut self, rec: Rec, mut next: Rec, place: i64, seq: u64) -> Result<()> {
        let t = type_index(rec.rule_type);
        let (run, first_seen) = (self.plan.run, next.first_seen_us());
        // The entry was last seen when it was before it moved.
        if next.seen == Seen::First {
            next.seen = Seen::Run(rec.first_run);
        }
        next.id = 0;
        next.place = Some(place);
        next.first_run = run;
        next.first_seen = (first_seen != run.at).then_some(first_seen);
        self.close(rec)?;
        self.ch.added[t] += 1;
        self.new[t].set(seq);
        self.stays(&next);
        self.write(&next, Some(seq))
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
            Listing::Replay(replay) => match (mode, s.observed) {
                (Mode::Drop, _) => return self.close(rec),
                (Mode::Aggregate, Some(o)) => {
                    let last = match replay.observed {
                        Some(file) if !replay.was_aggregate[t] => file,
                        _ => self.view.last_seen(&next),
                    };
                    let now = Observed {
                        seen: last,
                        dropped: next.dropped,
                        in_file: false,
                    }
                    .later(o);
                    next.dropped = now.dropped;
                    if replay.listed_by(now) {
                        next.seen = Seen::Every;
                    } else if now.seen.id != last.id {
                        next.seen = Seen::Run(now.seen);
                    }
                }
                _ => {}
            },
        }
        let touches = !matches!(self.plan.listing, Listing::Expire { .. } | Listing::Recover)
            && !(matches!(self.plan.listing, Listing::Import | Listing::RecoverImport { .. })
                && mode != Mode::Aggregate);
        // The earliest first-seen time wins, in every mode that takes the entry.
        if touches && s.first_seen < next.first_seen_us() {
            next.first_seen = (s.first_seen != next.first_run.at).then_some(s.first_seen);
        }
        if let Some(place) = self.moved_to(&next) {
            return self.moved(rec, next, place, s.seq);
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
                if let Some(st) = self.stage.as_mut()
                    && !st.step_prime(&mut left)?
                {
                    self.merge = Some(merge);
                    return Ok(None);
                }
                if left == 0 {
                    self.merge = Some(merge);
                    return Ok(None);
                }
                left -= 1;
                if merge.peek()?.is_some_and(|r| !r.is_open()) {
                    merge.pull()?;
                    continue;
                }
                let staged = self
                    .stage
                    .as_ref()
                    .and_then(StagedInput::peek_ready)
                    .filter(|s| s.sect() == sect);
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
                    (_, Some(st)) => st.pull_ready(),
                };
                match (open, staged) {
                    (Some(r), None) => self.missing(r)?,
                    (None, Some(s)) => self.fresh(s)?,
                    (Some(r), Some(s)) => self.present(r, &s)?,
                    (None, None) => {}
                }
            }
            self.at_key = AtKey::default();
            self.sect += 1;
        }
        // A staged entry left over is one whose section the walk has passed: out of order.
        if let Some(st) = self.stage.as_mut() {
            if !st.step_prime(&mut left)? {
                return Ok(None);
            }
            if st.peek_ready().is_some() {
                return misuse("staged entries out of order");
            }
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
            if let Listing::Replay(Replay {
                observed: Some(file), ..
            }) = self.plan.listing
                && self.plan.modes[i] == Mode::Aggregate
            {
                ch.listed[i] = Some(file);
            }
            ch.open[i] = self.view.open[i]
                .saturating_add(ch.added[i])
                .saturating_sub(ch.removed[i]);
        }
        ch.redirect_samples = std::mem::take(&mut self.samples)
            .into_iter()
            .map(|(_, _, raw)| raw)
            .collect();
        let staged_by_type = self.stage.take().map_or([0; 3], |s| s.by_type());
        Ok(Some(Joined {
            changes: ch,
            staged_by_type,
            count_removals: self.plan.modes.map(|m| self.plan.listing.replaces_missing(m)),
            spool: out.finish().map_err(StoreError::scratch)?,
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
            let (seq, mut rec) = get_changed(bytes)?;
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
                    // Not part of the model: `a_replayed_file_corrects_only_what_it_listed`.
                    Listing::Replay(_) => continue,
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
            let mut keys: BTreeMap<(usize, &str), u64> = BTreeMap::new();
            let mut nets: BTreeMap<&str, u64> = BTreeMap::new();
            let mut work = Vec::new();
            for r in self.rows.iter().filter(|r| r.open()) {
                let t = r.rule_type();
                ch.open[t] += 1;
                let (rule_type, kind) = (type_of(r.ident.0).unwrap(), kind_of(r.ident.1).unwrap());
                if rule_type != RuleType::Browser {
                    work.push((rule_type, kind, &r.ident));
                    let ip = rule_type == RuleType::Ip;
                    let sect = Sect::of(rule_type, kind, r.ident.3, &r.ident.4, ip);
                    ch.load.addresses += u64::from(ip);
                    if ip && let Some((net, _)) = r.ident.2.split_once('.') {
                        let n = nets.entry(net).or_default();
                        *n += 1;
                        ch.load.in_one_net.0 = ch.load.in_one_net.0.max(*n);
                    }
                    // `$dnstype=A|AAAA` lists three bytes.
                    ch.load.condition_bytes += match record::condition_bytes(&r.ident.4) {
                        None => 0,
                        Some(0..8) => 8,
                        Some(n) => n as u64,
                    };
                    *keys.entry((sect.index(), &r.ident.2)).or_default() += 1;
                    if kind.is_pattern() || (kind == Kind::Badfilter && !ip) {
                        ch.load.pattern_bytes += (r.ident.2.len() + r.ident.4.len()) as u64;
                    }
                    let for_pattern = kind.is_pattern() || r.ident.4.contains("\"target\":\"pattern\"");
                    let carried = r.ident.3 == 4 && !r.ident.4.contains("dnsrewrite");
                    ch.load.patterns += u64::from(for_pattern && !carried);
                }
                if let Some(d) = r.dropped_at {
                    ch.dropped_min[t] = Some(ch.dropped_min[t].map_or(d, |m| m.min(d)));
                }
            }
            ch.load.at_one_key.0 = keys.into_values().max().unwrap_or(0);
            lookup_work(&work, &mut ch.load);
            ch.listed = self.listed;
            ch
        }
    }

    /// What `rules` make lookups do, from all of them at once.
    fn lookup_work(rules: &[(RuleType, Kind, &Key)], load: &mut Load) {
        // By section and key: what the conditions list, the rules, and the conditions of `$badfilter` rules.
        let mut keys: BTreeMap<(usize, &str), (u64, u64, u64)> = BTreeMap::new();
        // By the start of the text: what the conditions of patterns list, and the exceptions with `$dnsrewrite`.
        let mut alike: BTreeMap<Option<&str>, (u64, u64)> = BTreeMap::new();
        for &(rule_type, kind, (_, _, key, flags, value)) in rules {
            // The `$badfilter` rules without conditions here name no target.
            let rule = Rule::from_stored(rule_type.as_str(), kind.as_str(), key, *flags, value).ok();
            let spec = rule.as_ref().map(|r| r.spec.clone()).unwrap_or_default();
            let sect = Sect::of(rule_type, kind, *flags, value, rule_type == RuleType::Ip);
            let at = keys.entry((sect.index(), key)).or_default();
            let types = spec.dnstype.iter().map(|c| c.permitted.len()).sum::<usize>();
            let listed = (types + spec.denyallow.len()) as u64;
            match kind {
                Kind::Badfilter if listed > 0 => at.2 += listed + 1,
                Kind::Badfilter => {}
                Kind::Pattern | Kind::Regex => at.1 += 1,
                _ => (at.0, at.1) = (at.0 + listed, at.1 + 1),
            }
            if (kind == Kind::Pattern || kind == Kind::Badfilter && spec.dnsrewrite.is_some())
                && let Some(rule) = rule
            {
                let start = key.strip_prefix("||").map(|text| &text[..8]);
                let group = alike.entry(start).or_default();
                group.0 += listed;
                group.1 += u64::from(rule.is_exception() && rule.is_rewrite());
            }
        }
        let values = keys.values().map(|k| k.0).chain(alike.values().map(|g| g.0));
        load.values_together.0 = values.max().unwrap_or(0);
        load.badfilter_copies.0 = keys.values().map(|k| k.2 * (k.1 + 1)).sum();
        load.answers_for_most.0 = alike.remove(&None).map_or(0, |g| g.1);
        load.answers_alike.0 = alike.into_values().map(|g| g.1).max().unwrap_or(0);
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
                stored_line: None,
                wrong_after: i64::MAX,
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
            observed: None,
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
        let mut s = match rng.below(20) {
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
            11 => entry(
                RuleType::Dns,
                Kind::Name,
                &name,
                3,
                "{\"denyallow\":[\"example.a\"]}",
                now,
            ),
            8 => entry(RuleType::Dns, Kind::Regex, &format!("/h{h}/"), 3, "{}", now),
            9 => entry(RuleType::Dns, Kind::Badfilter, &name, 3, "{}", now),
            12 => {
                let text = [
                    format!("||trackers{h}*^"),
                    format!("||bannerad{h}*^"),
                    format!("a*{h}*^"),
                ];
                let text = &text[usize::try_from(rng.below(3)).unwrap()];
                let (flags, value) = [(4, "{}"), (3, "{\"denyallow\":[\"example.a\"]}")]
                    [usize::try_from(rng.below(2)).unwrap()];
                entry(RuleType::Dns, Kind::Pattern, text, flags, value, now)
            }
            15 => {
                let cancels = ["", "badfilter,"][usize::try_from(rng.below(2)).unwrap()];
                let text = ["||trackers", "a*"][usize::try_from(rng.below(2)).unwrap()];
                let line = format!("@@{text}{h}*^${cancels}dnsrewrite=NXDOMAIN;;");
                let read = picket_rules::classify::classify_adblock_line(&line, false);
                let picket_rules::classify::Line::Items(items) = read else {
                    panic!("{line}");
                };
                let [picket_rules::classify::Item::Rule(rule)] = &items[..] else {
                    panic!("{line}: {items:?}");
                };
                let (flags, value) = (rule.flags.bits(), rule.value_json());
                entry(RuleType::Dns, rule.kind, &rule.key, flags, &value, now)
            }
            13 => {
                let value = "{\"target\":\"name\",\"denyallow\":[\"example.a\",\"example.b\"]}";
                entry(RuleType::Dns, Kind::Badfilter, &name, 3, value, now)
            }
            14 => entry(
                RuleType::Dns,
                Kind::Name,
                &name,
                3,
                "{\"dnstype\":{\"permitted\":[1,28]}}",
                now,
            ),
            10 => entry(
                RuleType::Ip,
                Kind::Badfilter,
                &format!("192.0.2.{h}"),
                1,
                "{}",
                now,
            ),
            _ => entry(RuleType::Dns, Kind::Name, &name, 3, "{}", now),
        };
        // One rule has several spellings, and a file may give it a date of its own.
        s.raw = format!("{} #{}", s.key, rng.below(3));
        // The model has no order: `a_run_moves_the_rewrites_its_file_moved`.
        let ordered = record::has_dnsrewrite(&s.value_json);
        s.line_no = (!ordered && rng.below(8) != 0).then(|| rng.below(1000));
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
        assert_eq!(got.load.addresses, want.load.addresses, "addresses, {note}");
        assert_eq!(got.load.in_one_net.0, want.load.in_one_net.0, "one net, {note}");
        assert_eq!(
            got.load.condition_bytes, want.load.condition_bytes,
            "conditions, {note}"
        );
        assert_eq!(
            got.load.at_one_key.0, want.load.at_one_key.0,
            "at one key, {note}"
        );
        assert_eq!(
            got.load.pattern_bytes, want.load.pattern_bytes,
            "patterns, {note}"
        );
        assert_eq!(
            got.load.patterns, want.load.patterns,
            "rules for patterns, {note}"
        );
        let work = |l: &Load| {
            [
                l.values_together.0,
                l.badfilter_copies.0,
                l.answers_for_most.0,
                l.answers_alike.0,
            ]
        };
        assert_eq!(work(&got.load), work(&want.load), "lookup work, {note}");
        if full {
            assert_eq!(got.vs_added, want.vs_added, "gate added, {note}");
            assert_eq!(got.vs_removed, want.vs_removed, "gate removed, {note}");
        }
    }

    /// Only rewrites whose order changed are written again, and an earlier run keeps its order.
    #[test]
    fn a_run_moves_the_rewrites_its_file_moved() {
        let mut rng = Rng(11);
        let mut store = Store::new();
        let mut read = |n: u64, listing: Listing, lines: &[&str]| {
            let run = at_run(n);
            let lines = lines.iter().zip(1..).map(|(name, line)| {
                let mut s = host(name, run.at);
                if name.starts_with('r') {
                    s.value_json = "{\"dnsrewrite\":\"192.0.2.1\"}".into();
                    s.redirect = true;
                }
                s.line_no = Some(line);
                s.observed = match listing {
                    Listing::Replay(Replay {
                        observed: Some(seen), ..
                    }) => Some(Observed {
                        seen,
                        dropped: None,
                        in_file: true,
                    }),
                    _ => None,
                };
                s
            });
            let input = Input {
                lines: lines.collect(),
                ..Input::default()
            };
            let set = staged_set(&store.fs, &input, &mut rng);
            let spec = Spec {
                run,
                modes: [Mode::Aggregate; 3],
                listing,
                policy: 7,
            };
            let joined = store.join(Some(&set), &spec, &mut rng);
            let ch = joined.changes.clone();
            store.publish(joined, run, &mut rng);
            let order = |at: u64| {
                let records = store.records();
                let mut live: Vec<(i64, String)> = records
                    .iter()
                    .filter(|r| r.live_at(at) && record::has_dnsrewrite(&r.value_json))
                    .map(|r| (r.place(), reverse_dotted(&r.key)))
                    .collect();
                live.sort();
                live.into_iter()
                    .map(|(_, name)| name)
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            let counts = (ch.added[0], ch.removed[0], ch.records);
            assert_eq!(
                ch.vs_added[0],
                ch.added[0] - ch.removed[0],
                "the gates count no move"
            );
            assert!(
                store
                    .records()
                    .iter()
                    .all(|r| n > 9 || r.first_seen_us() == at_run(1).at)
            );
            (counts, order(n), order(1))
        };
        let full = Listing::Full { replace_all: false };
        let first = "r1.example r2.example r3.example";
        let start = ["r1.example", "r2.example", "r3.example", "a.example", "b.example"];
        assert_eq!(read(1, full, &start), ((5, 0, 5), first.into(), first.into()));
        let blocks = ["b.example", "r1.example", "a.example", "r2.example", "r3.example"];
        assert_eq!(read(2, full, &blocks), ((0, 0, 0), first.into(), first.into()));
        let moved = ["r3.example", "b.example", "r1.example", "r2.example", "a.example"];
        let order = "r3.example r1.example r2.example";
        assert_eq!(read(3, full, &moved), ((1, 1, 2), order.into(), first.into()));
        assert_eq!(read(4, full, &moved), ((0, 0, 0), order.into(), first.into()));
        // Another file's lines say nothing about this one's.
        let import = ["r2.example", "r1.example"];
        assert_eq!(read(5, Listing::Import, &import).1, order);
        // An entry the file has no more keeps its place; a new one goes above all.
        let above = ["r4.example", "r3.example", "r2.example", "a.example", "b.example"];
        let order = "r4.example r3.example r1.example r2.example";
        assert_eq!(read(10, full, &above).1, order);
        // Another parser reads one more rewrite in that file.
        let replay = Listing::Replay(Replay {
            observed: Some(at_run(10)),
            was_aggregate: [true; 3],
            replace_all: false,
        });
        let more = [
            "r4.example",
            "r3.example",
            "r5.example",
            "r2.example",
            "a.example",
            "b.example",
        ];
        let order = "r4.example r3.example r1.example r5.example r2.example";
        let (counts, now, _) = read(11, replay, &more);
        assert_eq!((counts, now), ((1, 0, 1), order.into()));
    }

    /// A move doesn't list an entry: it was last seen when it was before.
    #[test]
    fn a_moved_rewrite_keeps_its_last_seen_time() {
        let mut rng = Rng(12);
        let mut store = Store::new();
        let mut last_seen = |n: u64, mode: Mode, listing: Listing, names: [&str; 2]| {
            let run = at_run(n);
            let lines = names.iter().zip(1..).map(|(name, line)| Staged {
                value_json: "{\"dnsrewrite\":\"192.0.2.1\"}".into(),
                line_no: Some(line),
                observed: match listing {
                    Listing::Replay(Replay { observed, .. }) => observed.map(|seen| Observed {
                        seen,
                        dropped: None,
                        in_file: true,
                    }),
                    _ => None,
                },
                ..host(name, run.at)
            });
            let input = Input {
                lines: lines.collect(),
                ..Input::default()
            };
            let set = staged_set(&store.fs, &input, &mut rng);
            let spec = Spec {
                run,
                modes: [mode; 3],
                listing,
                policy: 7,
            };
            let joined = store.join(Some(&set), &spec, &mut rng);
            let moved = joined.changes.removed[0];
            store.publish(joined, run, &mut rng);
            let open: Vec<Rec> = store.records().into_iter().filter(Rec::is_open).collect();
            assert_eq!(open.len(), 2);
            let seen: BTreeSet<u64> = open.iter().map(|r| store.view.last_seen(r).id).collect();
            (moved, seen)
        };
        let (there, back) = (["a.example", "b.example"], ["b.example", "a.example"]);
        let full = Listing::Full { replace_all: false };
        let only = |run: u64| BTreeSet::from([run]);
        // A replaced type's entries were last seen by the run that added them, however often they move.
        assert_eq!(last_seen(1, Mode::Replace, full, there), (0, only(1)));
        assert_eq!(last_seen(2, Mode::Replace, full, back), (1, only(1)));
        assert_eq!(last_seen(3, Mode::Replace, full, there), (1, only(1)));
        // An aggregated type's by the newest listing, which a run that reads that file again isn't.
        assert_eq!(last_seen(4, Mode::Aggregate, full, back), (1, only(4)));
        let replay = Listing::Replay(Replay {
            observed: Some(at_run(4)),
            was_aggregate: [true; 3],
            replace_all: false,
        });
        assert_eq!(last_seen(5, Mode::Aggregate, replay, there), (1, only(4)));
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
            stored_line: None,
            wrong_after: i64::MAX,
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

    /// Monday listed `older` and `stale`, Tuesday listed `loose` and `same`, and an import on
    /// Wednesday brought `same` again and `imported`. The parser that now reads Tuesday's file
    /// again makes `tight` of the line it made `loose` of, and a rule of a line it ignored.
    #[test]
    fn a_replayed_file_corrects_only_what_it_listed() {
        let mut store = Store::new();
        let mut rng = Rng(23);
        let modes = [Mode::Aggregate, Mode::Replace, Mode::Drop];
        let [mon, tue, wed, replay, again, next] = [1, 2, 3, 4, 5, 6].map(at_run);
        let input = |hosts: &[&str], at: i64| Input {
            lines: hosts.iter().map(|h| host(h, at)).collect(),
            dates: Vec::new(),
        };
        for (run, hosts, listing) in [
            (
                mon,
                ["older.example", "stale.example"],
                Listing::Full { replace_all: false },
            ),
            (
                tue,
                ["loose.example", "same.example"],
                Listing::Full { replace_all: false },
            ),
            (wed, ["same.example", "imported.example"], Listing::Import),
        ] {
            let set = staged_set(&store.fs, &input(&hosts, run.at), &mut rng);
            let spec = Spec {
                run,
                modes,
                listing,
                policy: 99,
            };
            let joined = store.join(Some(&set), &spec, &mut rng);
            store.publish(joined, run, &mut rng);
        }

        let observed = move |seen: RunRef, dropped: Option<RunRef>| {
            Some(Observed {
                seen,
                dropped,
                in_file: seen == tue,
            })
        };
        let was_stale = move || {
            let mut s = host("corrected.example", mon.at);
            s.observed = observed(mon, Some(tue));
            s
        };
        let mut read_again = |store: &mut Store, run: RunRef| {
            let mut file = input(&["tight.example", "same.example", "ignored.example"], tue.at);
            for l in &mut file.lines {
                l.observed = observed(tue, None);
            }
            file.lines[0].raw = "the loose line".into();
            file.dates.push(("the loose line".into(), Some(mon.at)));
            file.lines.push(was_stale());
            // The same rule from a line dropped since: the file's listing is the later one.
            let mut dup = host("ignored.example", mon.at);
            dup.observed = observed(mon, Some(tue));
            file.lines.push(dup);
            let set = staged_set(&store.fs, &file, &mut rng);
            let plan = Plan {
                run,
                modes,
                listing: Listing::Replay(Replay {
                    observed: Some(tue),
                    was_aggregate: [true, false, false],
                    replace_all: false,
                }),
                replayed_replacement: None,
                replayed_listing: None,
                policy_drops: Box::new(|_| false),
                stored_line: Some(Arc::new(move |r: &Rec| match r.key.as_str() {
                    "example.older" | "example.corrected" => LineCheck::Same,
                    "example.stale" => LineCheck::Superseded(Box::new(was_stale())),
                    _ => LineCheck::Unknown,
                })),
                wrong_after: i64::MAX,
            };
            let mut join = Join::start(
                &store.fs,
                Path::new(STAGING),
                store.view.clone(),
                Some(&set),
                plan,
            )
            .unwrap();
            let joined = loop {
                if let Some(done) = join.step(some(&mut rng, 5)).unwrap() {
                    break done;
                }
            };
            let ch = joined.changes.clone();
            store.publish(joined, run, &mut rng);
            ch
        };
        let state = |store: &Store| -> BTreeMap<String, (bool, RunRef, Option<RunRef>, i64)> {
            let row = |r: Rec| {
                let seen = store.view.last_seen(&r);
                let key = r.key.trim_start_matches("example.").to_string();
                (key, (r.is_open(), seen, r.dropped, r.first_seen_us()))
            };
            store.records().into_iter().map(row).collect()
        };

        let ch = read_again(&mut store, replay);
        let want = BTreeMap::from(
            [
                ("older", (true, mon, Some(tue), mon.at)),
                ("stale", (false, mon, Some(tue), mon.at)),
                ("corrected", (true, mon, Some(tue), mon.at)),
                ("loose", (false, tue, None, tue.at)),
                ("tight", (true, tue, None, mon.at)),
                ("ignored", (true, tue, None, mon.at)),
                ("same", (true, wed, None, tue.at)),
                ("imported", (true, wed, None, wed.at)),
            ]
            .map(|(k, v)| (k.to_string(), v)),
        );
        assert_eq!(state(&store), want);
        assert_eq!((ch.added[0], ch.removed[0], ch.vs_removed[0]), (3, 2, 2));
        assert_eq!(ch.dropped[0], 0, "a file read again drops nothing");
        assert_eq!(ch.dropped_min[0], Some(tue.at), "the expiry clock stands");
        assert_eq!(store.view.listed[0], Some(tue), "the listing run stands");
        assert_eq!(ch.unaccounted, [1, 0, 0], "the import's line cannot tell");

        let ch = read_again(&mut store, again);
        assert_eq!(ch.records, 0, "the same file read again changes nothing");
        assert_eq!(state(&store), want);

        // The next listing drops what it no longer has, last seen when the source listed it.
        let set = staged_set(&store.fs, &input(&["same.example"], next.at), &mut rng);
        let spec = Spec {
            run: next,
            modes,
            listing: Listing::Full { replace_all: false },
            policy: 99,
        };
        let joined = store.join(Some(&set), &spec, &mut rng);
        store.publish(joined, next, &mut rng);
        let after = state(&store);
        assert_eq!(after["tight"], (true, tue, Some(next), mon.at));
        assert_eq!(after["corrected"], want["corrected"]);
    }

    #[test]
    fn streaming_join_matches_materialized_join_and_writes_no_staged_spool() {
        let mut rng_a = Rng(0x51a7_cafe);
        let mut rng_b = Rng(0x51a7_cafe);
        let mut store_a = Store::new();
        let mut store_b = Store::new();
        let r1 = RunRef {
            id: 1,
            at: 10_000_000,
        };
        let r2 = RunRef {
            id: 2,
            at: 20_000_000,
        };
        let lines1 = vec![
            host("ads.example", r1.at),
            host("ads.example", r1.at - 5000), // duplicate with earlier date
            host("sub.ads.example", r1.at),
            Staged {
                rule_type: RuleType::Dns,
                kind: Kind::Name,
                key: "example.canon".into(),
                flags: 1,
                value_json: "{}".into(),
                raw: "||canon.example^".into(),
                line_no: Some(10),
                first_seen: r1.at,
                addr: None,
                redirect: false,
                seq: 0,
                observed: None,
            },
            Staged {
                rule_type: RuleType::Dns,
                kind: Kind::Name,
                key: "example.weird".into(),
                flags: 1,
                value_json: "{\"custom\":true}".into(),
                raw: "  0.0.0.0   weird.example # trailing comment".into(),
                line_no: Some(11),
                first_seen: r1.at,
                addr: None,
                redirect: true,
                seq: 0,
                observed: None,
            },
            Staged {
                rule_type: RuleType::Ip,
                kind: Kind::IpLiteral,
                key: "198.51.100.7".into(),
                flags: 1,
                value_json: "{}".into(),
                raw: "198.51.100.7".into(),
                line_no: Some(12),
                first_seen: r1.at,
                addr: Some((
                    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 198, 51, 100, 7],
                    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 198, 51, 100, 7],
                )),
                redirect: false,
                seq: 0,
                observed: None,
            },
        ];
        let lines2 = vec![
            host("ads.example", r2.at),
            host("new.example", r2.at),
            Staged {
                rule_type: RuleType::Dns,
                kind: Kind::Name,
                key: "example.canon".into(),
                flags: 1,
                value_json: "{}".into(),
                raw: "||canon.example^".into(),
                line_no: Some(2),
                first_seen: r2.at,
                addr: None,
                redirect: false,
                seq: 0,
                observed: None,
            },
        ];
        for (r, lines) in [(r1, lines1), (r2, lines2)] {
            let modes = [Mode::Replace, Mode::Aggregate, Mode::Replace];
            let plan = |run_ref| Plan {
                run: run_ref,
                modes,
                listing: Listing::Full { replace_all: false },
                replayed_replacement: None,
                replayed_listing: None,
                policy_drops: Box::new(|_| false),
                stored_line: None,
                wrong_after: i64::MAX,
            };
            // Materialized path
            let set_a = staged_set(
                &store_a.fs,
                &Input {
                    lines: lines.clone(),
                    dates: Vec::new(),
                },
                &mut rng_a,
            );
            let mut ja = Join::start(
                &store_a.fs,
                Path::new("/d/staging"),
                store_a.view.clone(),
                Some(&set_a),
                plan(r),
            )
            .unwrap();
            let done_a = loop {
                if let Some(d) = ja.step(2).unwrap() {
                    break d;
                }
            };
            // Streaming path
            let mut stage_b = Stage::new(&store_b.fs, Path::new("/d/staging"));
            for s in &lines {
                stage_b.push(s).unwrap();
            }
            let collapse_b = stage_b.finish().unwrap();
            assert!(!collapse_b.has_dates());
            let stream_b = collapse_b.try_into_stream().ok().unwrap();
            let log_before = store_b.mem.log().len();
            let mut jb = Join::start_streaming(
                &store_b.fs,
                Path::new("/d/staging"),
                store_b.view.clone(),
                stream_b,
                plan(r),
            )
            .unwrap();
            let done_b = loop {
                if let Some(d) = jb.step(2).unwrap() {
                    break d;
                }
            };
            assert!(
                store_b.mem.log()[log_before..]
                    .iter()
                    .all(|(op, p)| !(*op == super::super::fs::Op::Create
                        && p.to_string_lossy().contains("/staged-"))),
                "streaming join must never create a staged-*.tmp spool"
            );
            assert_eq!(done_a.changes, done_b.changes);
            assert_eq!(done_a.staged_by_type, done_b.staged_by_type);
            store_a.publish(done_a, r, &mut rng_a);
            store_b.publish(done_b, r, &mut rng_b);
            assert_eq!(store_a.records(), store_b.records());
            assert_eq!(
                store_a.view.segs.last().unwrap().meta().blake3,
                store_b.view.segs.last().unwrap().meta().blake3,
                "segment bytes must be bit-for-bit identical"
            );
        }
    }

    #[test]
    fn streaming_join_and_misp_dates_yield_within_step_budget() {
        let store = Store::new();
        let r1 = RunRef {
            id: 1,
            at: 10_000_000,
        };
        let mut stage = Stage::new(&store.fs, Path::new("/d/staging"));
        // 50 duplicate lines of one identity with decreasing timestamps: first raw stands, min date wins.
        for i in 0..50u64 {
            let mut s = host("dup.example", r1.at - i64::try_from(i * 100).unwrap());
            s.raw = if i == 0 {
                "||dup.example^".into()
            } else {
                format!("0.0.0.0 dup.example # dup {i}")
            };
            s.line_no = Some(i + 1);
            stage.push(&s).unwrap();
        }
        let collapse = stage.finish().unwrap();
        assert_eq!(collapse.pushed(), 50);
        let stream = collapse.try_into_stream().ok().unwrap();
        let mut join = Join::start_streaming(
            &store.fs,
            Path::new("/d/staging"),
            store.view.clone(),
            stream,
            Plan {
                run: r1,
                modes: [Mode::Replace; 3],
                listing: Listing::Full { replace_all: false },
                replayed_replacement: None,
                replayed_listing: None,
                policy_drops: Box::new(|_| false),
                stored_line: None,
                wrong_after: i64::MAX,
            },
        )
        .unwrap();
        let mut steps = 0usize;
        let done = loop {
            steps += 1;
            if let Some(j) = join.step(1).unwrap() {
                break j;
            }
            assert!(steps < 500, "streaming join did not terminate");
        };
        assert!(
            steps >= 50,
            "must yield across duplicate group, took {steps} steps"
        );
        assert_eq!(done.staged_by_type, [1, 0, 0]);
        let mut rd = done.spool.reader().unwrap();
        let rec_bytes = rd.pull().unwrap().unwrap();
        let mut rdr = Reader::new(rec_bytes);
        assert_eq!(rdr.u8().unwrap(), REC_NEW);
        let _ = rdr.var().unwrap();
        let rec = record::decode_plain(&mut rdr).unwrap();
        assert_eq!(rec.raw, "||dup.example^");
        assert_eq!(rec.first_seen, Some(r1.at - 4900));

        // MISP date reduction must also yield one budget unit at a time on large groups.
        let mut mstage = Stage::new(&store.fs, Path::new("/d/staging"));
        for i in 0..10u64 {
            mstage
                .push(&Staged {
                    rule_type: RuleType::Dns,
                    kind: Kind::Name,
                    key: format!("example.m{i}"),
                    flags: 1,
                    value_json: "{}".into(),
                    raw: "many.example".into(),
                    line_no: Some(i + 1),
                    first_seen: 9_000_000,
                    addr: None,
                    redirect: false,
                    seq: 0,
                    observed: None,
                })
                .unwrap();
        }
        for i in 0..30i64 {
            if i % 5 == 0 {
                mstage.push_date("many.example", None).unwrap();
            } else {
                mstage
                    .push_date("many.example", Some(8_000_000 - i * 1000))
                    .unwrap();
            }
        }
        let mut mcollapse = mstage.finish().unwrap();
        let mut msteps = 0usize;
        let set = loop {
            msteps += 1;
            if let Some(s) = mcollapse.step(1).unwrap() {
                break s;
            }
            assert!(msteps < 500, "MISP collapse did not terminate");
        };
        assert!(
            msteps >= 40,
            "MISP dates/rows should yield per step, took {msteps} steps"
        );
        assert_eq!(set.rows, 10);
        assert_eq!(set.bad_dates, 6);
        let mut srd = set.reader().unwrap();
        while let Some(s) = srd.pull().unwrap() {
            assert_eq!(s.first_seen, 8_000_000 - 29 * 1000);
        }
    }

    #[test]
    fn corrupt_sorter_spill_is_scratch_error_not_committed_store_damage() {
        let mut store = Store::new();
        let mut rng = Rng(0x7777);
        let r1 = RunRef {
            id: 1,
            at: 10_000_000,
        };
        let initial = staged_set(
            &store.fs,
            &Input {
                lines: vec![host("keep.example", r1.at)],
                dates: Vec::new(),
            },
            &mut rng,
        );
        let mut j1 = Join::start(
            &store.fs,
            Path::new("/d/staging"),
            store.view.clone(),
            Some(&initial),
            Plan {
                run: r1,
                modes: [Mode::Replace; 3],
                listing: Listing::Full { replace_all: false },
                replayed_replacement: None,
                replayed_listing: None,
                policy_drops: Box::new(|_| false),
                stored_line: None,
                wrong_after: i64::MAX,
            },
        )
        .unwrap();
        let done1 = j1.step(usize::MAX).unwrap().unwrap();
        store.publish(done1, r1, &mut rng);

        // Build a stage that spills to disk under /d/staging/stage-*.tmp (using > SORT_BYTES).
        let mut stage = Stage::new(&store.fs, Path::new("/d/staging"));
        let r2 = RunRef {
            id: 2,
            at: 20_000_000,
        };
        // Use a large verbatim value_json to cross the 32 MiB STAGE_SORT_BYTES budget quickly.
        let pad = "x".repeat(32 * 1024);
        for i in 0..1150u64 {
            let mut s = host(&format!("spill{i:04}.example"), r2.at);
            s.value_json = format!("{{\"pad\":\"{pad}\"}}");
            stage.push(&s).unwrap();
        }
        let collapse = stage.finish().unwrap();
        let spill_files: Vec<PathBuf> = store
            .mem
            .files()
            .into_iter()
            .filter(|p| p.to_string_lossy().contains("/stage-"))
            .collect();
        assert!(!spill_files.is_empty(), "expected spilled stage-*.tmp run");
        // Corrupt the spill file near its end so a later frame fails CRC inside Join::step.
        for p in &spill_files {
            let mut bytes = store.mem.read(p).unwrap();
            let mid = bytes.len() / 2;
            bytes[mid] ^= 0xff;
            store.mem.overwrite(p, &bytes);
        }
        let stream = collapse.try_into_stream().ok().unwrap();
        let mut j2 = Join::start_streaming(
            &store.fs,
            Path::new("/d/staging"),
            store.view.clone(),
            stream,
            Plan {
                run: r2,
                modes: [Mode::Replace; 3],
                listing: Listing::Full { replace_all: false },
                replayed_replacement: None,
                replayed_listing: None,
                policy_drops: Box::new(|_| false),
                stored_line: None,
                wrong_after: i64::MAX,
            },
        )
        .unwrap();
        let err = loop {
            match j2.step(16) {
                Ok(None) => continue,
                Ok(Some(_)) => panic!("expected corrupt spill error"),
                Err(e) => break e,
            }
        };
        assert!(
            !err.is_damage(),
            "corrupt sorter spill must NEVER report committed store damage: {err:?}"
        );
        assert!(matches!(err, StoreError::Scratch(_)), "got {err:?}");
    }

    #[test]
    fn misp_dates_reduce_duplicates_and_count_bad_dates_exact() {
        let store = Store::new();
        let mut stage = Stage::new(&store.fs, Path::new("/d/staging"));
        // Two distinct entries sharing the same `raw` text, with multiple valid and invalid dates.
        for (i, kind) in [Kind::Name, Kind::Pattern].into_iter().enumerate() {
            stage
                .push(&Staged {
                    rule_type: RuleType::Dns,
                    kind,
                    key: format!("example.misp{i}"),
                    flags: 1,
                    value_json: "{}".into(),
                    raw: "shared.example".into(),
                    line_no: Some(i as u64 + 1),
                    first_seen: 9_000_000,
                    addr: None,
                    redirect: false,
                    seq: 0,
                    observed: None,
                })
                .unwrap();
        }
        stage.push_date("shared.example", Some(5_000_000)).unwrap();
        stage.push_date("shared.example", None).unwrap();
        stage.push_date("shared.example", Some(2_000_000)).unwrap();
        stage.push_date("shared.example", None).unwrap();
        stage.push_date("shared.example", Some(7_000_000)).unwrap();
        let mut collapse = stage.finish().unwrap();
        assert!(collapse.has_dates());
        let set = loop {
            if let Some(s) = collapse.step(1).unwrap() {
                break s;
            }
        };
        assert_eq!(set.rows, 2);
        assert_eq!(set.bad_dates, 2);
        let mut rd = set.reader().unwrap();
        let mut seen = Vec::new();
        while let Some(s) = rd.pull().unwrap() {
            seen.push(s.first_seen);
        }
        assert_eq!(seen, vec![2_000_000, 2_000_000]);
    }

    fn adblock_host(name: &str, now: i64) -> Staged {
        let raw = format!("||{name}^");
        let value_json = format!("{{\"pattern\":\"{raw}\"}}");
        let mut s = entry(
            RuleType::Dns,
            Kind::Name,
            &reverse_dotted(name),
            3,
            &value_json,
            now,
        );
        s.raw = raw;
        s
    }

    fn shuffled_z_staged(unique: u64, reps: u64, at: i64) -> Vec<Staged> {
        let mut rng = Rng(0x5eed_cafe);
        let mut out = Vec::with_capacity(usize::try_from(unique * reps).unwrap_or(0));
        for rep in 0..reps {
            for i in 0..unique {
                let mut s = adblock_host(&format!("z{i:05}.example"), at - i64::try_from(rep).unwrap());
                s.line_no = Some(rep * unique + i + 1);
                out.push(s);
            }
        }
        for i in (1..out.len()).rev() {
            let j = usize::try_from(rng.below(i as u64 + 1)).unwrap_or(0);
            out.swap(i, j);
        }
        out
    }

    fn drain_collapse(mut collapse: Collapse) -> StagedSet {
        loop {
            if let Some(set) = collapse.step(usize::MAX).unwrap() {
                return set;
            }
        }
    }

    fn drain_join(mut join: Join) -> Joined {
        loop {
            if let Some(joined) = join.step(usize::MAX).unwrap() {
                return joined;
            }
        }
    }

    fn full_replace_plan(run: RunRef) -> Plan {
        Plan {
            run,
            modes: [Mode::Replace; 3],
            listing: Listing::Full { replace_all: false },
            replayed_replacement: None,
            replayed_listing: None,
            policy_drops: Box::new(|_| false),
            stored_line: None,
            wrong_after: i64::MAX,
        }
    }

    fn repeated_passes_z_staged(unique: u64, passes: u64, at: i64) -> Vec<Staged> {
        let mut out = Vec::with_capacity(usize::try_from(unique * passes).unwrap_or(0));
        for pass in 0..passes {
            for i in 0..unique {
                let mut s = adblock_host(&format!("z{i:05}.example"), at - i64::try_from(pass).unwrap());
                s.line_no = Some(pass * unique + i + 1);
                out.push(s);
            }
        }
        out
    }

    #[derive(Clone, Copy)]
    enum StreamChoice {
        Materialize,
        Gated,
        ForceStream,
    }

    fn run_replacement_ingest(
        seed_a: &[Staged],
        z_lines: &[Staged],
        budget: usize,
        r1: RunRef,
        r2: RunRef,
        choice: StreamChoice,
    ) -> (u64, bool, usize, Vec<Rec>) {
        let mut store = Store::new();
        let mut rng = Rng(99);
        let staging = Path::new("/d/staging");

        // 1. Seed initial `a*.example` head when non-empty.
        if !seed_a.is_empty() {
            let mut s1 = Stage::with_budget(&store.fs, staging, 128 * 1024);
            for s in seed_a {
                s1.push(s).unwrap();
            }
            let set1 = drain_collapse(s1.finish().unwrap());
            let j1 = Join::start(
                &store.fs,
                staging,
                store.view.clone(),
                Some(&set1),
                full_replace_plan(r1),
            )
            .unwrap();
            let d1 = drain_join(j1);
            drop(set1);
            store.publish(d1, r1, &mut rng);
        }

        // 2. Measure peak allocated bytes across full replacement ingest (Stage + Collapse/Stream + Join + publish).
        let baseline = store.mem.used_bytes();
        store.mem.reset_peak();
        let mut s2 = Stage::with_budget(&store.fs, staging, budget);
        for s in z_lines {
            s2.push(s).unwrap();
        }
        let head_bytes: u64 = store.view.segs.iter().map(|s| s.meta().bytes).sum();
        let collapse = s2.finish().unwrap();
        let spilled_runs = match &collapse.phase {
            Phase::Collapse { sorted, .. } => sorted.spilled_runs(),
            _ => 0,
        };
        let plan = full_replace_plan(r2);
        let streamed = match choice {
            StreamChoice::Materialize => false,
            StreamChoice::Gated => collapse.should_stream_for_head(head_bytes),
            StreamChoice::ForceStream => true,
        };
        let (staged_set, j2) = if streamed {
            let stream = collapse.try_into_stream().ok().unwrap();
            let join = Join::start_streaming(&store.fs, staging, store.view.clone(), stream, plan).unwrap();
            (None, join)
        } else {
            let set = drain_collapse(collapse);
            let join = Join::start(&store.fs, staging, store.view.clone(), Some(&set), plan).unwrap();
            (Some(set), join)
        };
        let d2 = drain_join(j2);
        drop(staged_set);
        store.publish(d2, r2, &mut rng);
        let peak_delta = store.mem.peak_bytes().saturating_sub(baseline);
        (peak_delta, streamed, spilled_runs, store.records())
    }

    #[test]
    fn replacement_ingest_peak_scratch_never_exceeds_materialized_path() {
        let r1 = RunRef {
            id: 1,
            at: 10_000_000,
        };
        let r2 = RunRef {
            id: 2,
            at: 20_000_000,
        };
        let seed_a: Vec<Staged> = (0..6_000u64)
            .map(|i| adblock_host(&format!("a{i:05}.example"), r1.at))
            .collect();

        // 1. Empty head with multi-run cross-run-only duplicates streams safely (`<= materialized`).
        // 2. Large `a*` head with a single spilled run (plus tail duplicates) streams safely.
        // 3. Large `a*` head with multi-run cross-run-only duplicates (`in_buf_dups == 0`) and
        //    shuffled multi-run duplicates fall back to materialized collapse so sort runs do not
        //    overlap with close records.
        struct ReplacementCase<'a> {
            label: &'a str,
            head: &'a [Staged],
            z_lines: Vec<Staged>,
            budget: usize,
            min_runs: usize,
            max_runs: usize,
            expect_stream: bool,
        }

        let cross_run_dups = repeated_passes_z_staged(2_500, 4, r2.at);
        let cases = [
            ReplacementCase {
                label: "empty-head-cross-run-dups",
                head: &[],
                z_lines: cross_run_dups.clone(),
                budget: 128 * 1024,
                min_runs: 2,
                max_runs: usize::MAX,
                expect_stream: true,
            },
            ReplacementCase {
                label: "single-spill-large-head",
                head: &seed_a,
                z_lines: repeated_passes_z_staged(1_200, 2, r2.at),
                budget: 200 * 1024,
                min_runs: 1,
                max_runs: 1,
                expect_stream: true,
            },
            ReplacementCase {
                label: "cross-run-dups-large-head",
                head: &seed_a,
                z_lines: cross_run_dups.clone(),
                budget: 128 * 1024,
                min_runs: 2,
                max_runs: usize::MAX,
                expect_stream: false,
            },
            ReplacementCase {
                label: "shuffled-5x-large-head",
                head: &seed_a,
                z_lines: shuffled_z_staged(1_200, 5, r2.at),
                budget: 128 * 1024,
                min_runs: 2,
                max_runs: usize::MAX,
                expect_stream: false,
            },
        ];
        for case in cases {
            let (mat_peak, mat_streamed, mat_runs, mat_recs) = run_replacement_ingest(
                case.head,
                &case.z_lines,
                case.budget,
                r1,
                r2,
                StreamChoice::Materialize,
            );
            let (gated_peak, gated_streamed, gated_runs, gated_recs) =
                run_replacement_ingest(case.head, &case.z_lines, case.budget, r1, r2, StreamChoice::Gated);
            assert!(!mat_streamed);
            assert_eq!(mat_runs, gated_runs);
            assert!(
                (case.min_runs..=case.max_runs).contains(&gated_runs),
                "{}: expected spilled runs in {}..={}, got {gated_runs}",
                case.label,
                case.min_runs,
                case.max_runs
            );
            assert_eq!(
                gated_streamed, case.expect_stream,
                "{}: unexpected streaming gate choice",
                case.label
            );
            assert_eq!(
                mat_recs, gated_recs,
                "{}: committed records must match",
                case.label
            );
            assert!(
                gated_peak <= mat_peak,
                "{}: gated streaming peak ({gated_peak}) exceeded materialized peak ({mat_peak})",
                case.label
            );
        }

        // Verify the cross-run-only duplicate case genuinely reproduces the streaming peak overrun
        // that `should_stream_for_head` avoids.
        let (mat_peak, _, _, _) = run_replacement_ingest(
            &seed_a,
            &cross_run_dups,
            128 * 1024,
            r1,
            r2,
            StreamChoice::Materialize,
        );
        let (forced_peak, forced_streamed, _, _) = run_replacement_ingest(
            &seed_a,
            &cross_run_dups,
            128 * 1024,
            r1,
            r2,
            StreamChoice::ForceStream,
        );
        assert!(forced_streamed);
        assert!(
            forced_peak > mat_peak,
            "expected forced streaming ({forced_peak}) on cross-run-only dups to exceed materialized ({mat_peak})"
        );
    }
}
