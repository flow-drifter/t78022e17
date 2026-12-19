//! Keeping a feed's store in shape (decision 0003, Merging, folding, retention; 0060 §5): when
//! a merge or a fold is due, the view a finished one leaves behind, and the salvage of a damaged
//! store's files into the base its rebuild starts from.
//!
//! The work itself is [`super::view::Rewrite`] for a merge or a fold and [`super::run`] for the
//! downloads a rebuild replays; the jobs that drive them live with the feeds.

use std::cmp::Ordering;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::Result;
use super::codec::{Reader, put_bytes};
use super::feed::{FeedView, PerType, type_index};
use super::fs::FsRef;
use super::record::{self, Rec, Sect, kind_code, type_code};
use super::run::ident_bytes;
use super::segment::{Salvage, SegMeta, SegWriter, Segment};
use super::sort::{Sorted, Sorter};

/// More deltas than this are merged into one.
pub const MAX_DELTAS: usize = 8;
/// Memory of the sort of salvaged records.
const SALVAGE_SORT_BYTES: usize = 32 << 20;
/// Blocks a salvage step reads, and records it writes, per megabyte of its budget.
const BLOCKS_PER_MIB: u64 = 16;
const RECORDS_PER_MIB: u64 = 4096;

/// The maintenance a store is due.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Due {
    /// Its deltas (every segment after the first) become one.
    Merge,
    /// All of it becomes a new base, without the closed records no reader can ask about.
    Fold,
}

/// What `view` is due, given the oldest run a reader may still ask it about (`floor`).
///
/// A fold: the deltas have reached a quarter of the base's bytes, or the closed records a fold
/// could drop (those of segments whose every closing run is at or below the floor) a quarter
/// of the base's records. Else a merge, past [`MAX_DELTAS`] deltas.
pub fn due(view: &FeedView, floor: u64) -> Option<Due> {
    let (base, deltas) = view.segs.split_first()?;
    let base = base.meta();
    let delta_bytes = deltas.iter().fold(0u64, |n, s| n.saturating_add(s.meta().bytes));
    if !deltas.is_empty() && delta_bytes.saturating_mul(4) >= base.bytes {
        return Some(Due::Fold);
    }
    let droppable = view
        .segs
        .iter()
        .map(|s| s.meta())
        .filter(|m| m.closed > 0 && m.max_removed_run <= floor)
        .fold(0u64, |n, m| n.saturating_add(m.closed));
    if droppable > 0 && droppable.saturating_mul(4) >= base.records {
        return Some(Due::Fold);
    }
    (deltas.len() > MAX_DELTAS).then_some(Due::Merge)
}

/// What a fold with this floor keeps: every record but those closed at or below it.
pub fn kept_above(floor: u64) -> impl FnMut(&Rec) -> bool {
    move |r| r.removed.is_none_or(|x| x.id > floor)
}

/// The view after a merge or a fold replaced `old` (the segments it read, oldest first) by
/// `new` (none when nothing was left), with the floor a fold raised. `None` when `cur` no
/// longer holds exactly those segments next to one another: the control rows said the same and
/// the job's file is dropped. Segments published since stay after the new one.
pub fn replaced(
    cur: &FeedView,
    old: &[Arc<Segment>],
    new: Option<Arc<Segment>>,
    floor: Option<u64>,
) -> Option<FeedView> {
    let first = old.first()?;
    let start = cur.segs.iter().position(|s| Arc::ptr_eq(s, first))?;
    let have = cur.segs.get(start..start + old.len())?;
    if have.iter().zip(old).any(|(a, b)| !Arc::ptr_eq(a, b)) {
        return None;
    }
    let mut segs = cur.segs.get(..start)?.to_vec();
    segs.extend(new);
    segs.extend_from_slice(cur.segs.get(start + old.len()..)?);
    let mut view = cur.clone();
    view.segs = segs;
    if let Some(f) = floor {
        view.floor_run = view.floor_run.max(f);
    }
    Some(view)
}

// --- salvage -------------------------------------------------------------------------------------

/// What a salvage made of a damaged store's files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Salvaged {
    /// The segment written: the open entries that could still be read.
    pub meta: SegMeta,
    pub open: PerType<u64>,
    pub by_kind: super::feed::MatchKindCounts,
    pub dropped_min: PerType<Option<i64>>,
    /// Records read from intact blocks, every state of every entry counted.
    pub read: u64,
    /// Blocks that passed their checksum and did not decode, and files that could not be
    /// opened or had no run table left.
    pub undecodable: u64,
    pub unreadable_files: u64,
}

// A salvaged record in the sorter: section and identity, id, the place of its file among the
// store's segments, then the record in full. The newest state of an entry is the last of its
// records in that order.
fn put_salvaged(r: &Rec, ordinal: u32, out: &mut Vec<u8>) {
    let sect = r.sect();
    out.push(u8::try_from(sect.index()).unwrap_or(0));
    if sect == Sect::Addr {
        let (first, last) = r.addr.unwrap_or(([0; 16], [0; 16]));
        out.extend_from_slice(&first);
        out.extend_from_slice(&last);
    }
    put_bytes(out, r.key.as_bytes());
    out.push(type_code(r.rule_type));
    out.push(kind_code(r.kind));
    out.extend_from_slice(&r.flags.to_be_bytes());
    put_bytes(out, r.value_json.as_bytes());
    out.extend_from_slice(&r.id.to_be_bytes());
    out.extend_from_slice(&ordinal.to_be_bytes());
    record::encode_plain(r, out);
}

fn salvaged_cmp(a: &[u8], b: &[u8]) -> Ordering {
    let (mut ra, mut rb) = (Reader::new(a), Reader::new(b));
    match (ident_bytes(&mut ra), ident_bytes(&mut rb)) {
        (Ok(x), Ok(y)) => x
            .cmp(&y)
            .then_with(|| match (ra.array::<12>(), rb.array::<12>()) {
                (Ok(p), Ok(q)) => p.cmp(&q),
                _ => a.cmp(b),
            }),
        _ => a.cmp(b),
    }
}

fn get_salvaged(rec: &[u8]) -> Result<Rec> {
    let mut r = Reader::new(rec);
    ident_bytes(&mut r)?;
    r.array::<12>()?;
    record::decode_plain(&mut r)
}

enum Phase {
    /// Reading the files, oldest first.
    Read(Box<Reading>),
    /// Writing the open entries, each in its newest state.
    Write(Box<Writing>),
    Done,
}

struct Reading {
    files: std::vec::IntoIter<PathBuf>,
    /// The place of the file being read among the store's segments.
    ordinal: u32,
    open: Option<Salvage>,
    scanned: bool,
    sorter: Sorter,
}

struct Writing {
    sorted: Sorted,
    writer: SegWriter,
    /// The newest record so far of the entry being read.
    entry: Option<Rec>,
    /// The open entry so far of the rule being read.
    keep: Option<Rec>,
}

/// Reads what the segments of a damaged store still give and writes the entries open in it as
/// one segment: the state its rebuild replays the feed's downloads onto. An entry whose newest
/// record was lost is taken in an older state (0060 §5); should that leave a rule with two open
/// entries, the one added last stands.
pub struct Salvager {
    fs: FsRef,
    staging: PathBuf,
    out: PathBuf,
    phase: Phase,
    buf: Vec<u8>,
    block: Vec<Rec>,
    done: Salvaged,
}

impl Salvager {
    /// Starts a salvage of `files` (the store's segments, oldest first) into the segment `out`.
    pub fn start(fs: &FsRef, staging: &Path, files: Vec<PathBuf>, out: &Path) -> Salvager {
        Salvager {
            fs: fs.clone(),
            staging: staging.to_path_buf(),
            out: out.to_path_buf(),
            phase: Phase::Read(Box::new(Reading {
                files: files.into_iter(),
                ordinal: 0,
                open: None,
                scanned: false,
                sorter: Sorter::new(fs, staging, "salvage", SALVAGE_SORT_BYTES, salvaged_cmp),
            })),
            buf: Vec::new(),
            block: Vec::new(),
            done: Salvaged {
                meta: SegMeta {
                    records: 0,
                    open: 0,
                    closed: 0,
                    by_sect: [0; 4],
                    min_id: 0,
                    max_id: 0,
                    max_first_run: 0,
                    max_removed_run: 0,
                    bytes: 0,
                    blake3: [0; 32],
                },
                open: [0; 3],
                by_kind: super::feed::MatchKindCounts::default(),
                dropped_min: [None; 3],
                read: 0,
                undecodable: 0,
                unreadable_files: 0,
            },
        }
    }

    fn write(writer: &mut SegWriter, done: &mut Salvaged, r: &Rec) -> Result<()> {
        let t = type_index(r.rule_type);
        done.open[t] += 1;
        done.by_kind.add_rec(r);
        if let Some(d) = r.dropped {
            done.dropped_min[t] = Some(done.dropped_min[t].map_or(d.at, |m| m.min(d.at)));
        }
        writer.add(r)
    }

    /// Works on for about `bytes` of reading. `Some` once the segment is written and synced.
    pub fn step(&mut self, bytes: u64) -> Result<Option<Salvaged>> {
        let mib = (bytes >> 20).max(1);
        match std::mem::replace(&mut self.phase, Phase::Done) {
            Phase::Read(reading) => {
                let Reading {
                    mut files,
                    mut ordinal,
                    mut open,
                    mut scanned,
                    mut sorter,
                } = *reading;
                let mut blocks = mib.saturating_mul(BLOCKS_PER_MIB);
                loop {
                    let Some(mut salvage) = open.take() else {
                        let Some(path) = files.next() else {
                            self.phase = Phase::Write(Box::new(Writing {
                                sorted: sorter.finish()?,
                                writer: SegWriter::create(&self.fs, &self.out, &self.staging)?,
                                entry: None,
                                keep: None,
                            }));
                            return Ok(None);
                        };
                        match Salvage::open(&self.fs, &path) {
                            Ok(s) => open = Some(s),
                            // A file that is lost gives nothing. Any other failure to open it
                            // (no handle, no memory, no permission) fails the step with the
                            // file still to read: the rebuild is tried again, and a whole
                            // file is never replaced for an error of the moment.
                            Err(e) if e.is_damage() => self.done.unreadable_files += 1,
                            Err(e) => {
                                self.phase = Phase::Read(Box::new(Reading {
                                    files: std::iter::once(path).chain(files).collect::<Vec<_>>().into_iter(),
                                    ordinal,
                                    open: None,
                                    scanned,
                                    sorter,
                                }));
                                return Err(e);
                            }
                        }
                        ordinal = ordinal.saturating_add(1);
                        scanned = false;
                        continue;
                    };
                    if !scanned {
                        scanned = match salvage.scan(bytes.max(1 << 20)) {
                            Ok(done) => done,
                            Err(e) => {
                                self.phase = Phase::Read(Box::new(Reading {
                                    files,
                                    ordinal,
                                    open: Some(salvage),
                                    scanned,
                                    sorter,
                                }));
                                return Err(e);
                            }
                        };
                        if !scanned {
                            open = Some(salvage);
                            break;
                        }
                        // Without a run table no record of the file can be read.
                        if salvage.has_runs() {
                            open = Some(salvage);
                        } else {
                            self.done.unreadable_files += 1;
                        }
                        continue;
                    }
                    self.block.clear();
                    let more = match salvage.next_block(&mut self.block) {
                        Ok(more) => more,
                        Err(e) => {
                            self.phase = Phase::Read(Box::new(Reading {
                                files,
                                ordinal,
                                open: Some(salvage),
                                scanned,
                                sorter,
                            }));
                            return Err(e);
                        }
                    };
                    if !more {
                        self.done.read += salvage.records();
                        self.done.undecodable += salvage.undecodable();
                        continue;
                    }
                    for r in &self.block {
                        self.buf.clear();
                        put_salvaged(r, ordinal, &mut self.buf);
                        sorter.push(&self.buf)?;
                    }
                    open = Some(salvage);
                    blocks = blocks.saturating_sub(1);
                    if blocks == 0 {
                        break;
                    }
                }
                self.phase = Phase::Read(Box::new(Reading {
                    files,
                    ordinal,
                    open,
                    scanned,
                    sorter,
                }));
                Ok(None)
            }
            Phase::Write(writing) => {
                let Writing {
                    mut sorted,
                    mut writer,
                    mut entry,
                    mut keep,
                } = *writing;
                for _ in 0..mib.saturating_mul(RECORDS_PER_MIB) {
                    let next = sorted.pull()?.map(get_salvaged).transpose()?;
                    // The records of one entry end: its last is its newest state.
                    let same_entry = match (&entry, &next) {
                        (Some(e), Some(n)) => e.sect() == n.sect() && e.cmp_order(n) == Ordering::Equal,
                        _ => false,
                    };
                    if !same_entry && let Some(e) = entry.take() {
                        let same_rule = next.as_ref().is_some_and(|n| {
                            e.sect() == n.sect() && e.ident().order(&n.ident()) == Ordering::Equal
                        });
                        if e.is_open() {
                            keep = Some(e);
                        }
                        if !same_rule && let Some(k) = keep.take() {
                            Self::write(&mut writer, &mut self.done, &k)?;
                        }
                    }
                    match next {
                        Some(n) => entry = Some(n),
                        None => {
                            self.done.meta = writer.finish()?;
                            return Ok(Some(self.done.clone()));
                        }
                    }
                }
                self.phase = Phase::Write(Box::new(Writing {
                    sorted,
                    writer,
                    entry,
                    keep,
                }));
                Ok(None)
            }
            Phase::Done => super::misuse("a salvage stepped after it finished"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::record::Seen;
    use super::super::record::tests::{cidr, name, run};
    use super::super::segment::tests::{mem, write};
    use super::super::view::{Merge, Rewrite};
    use super::*;

    fn open(fs: &FsRef, path: &str) -> Arc<Segment> {
        Segment::open(fs, Path::new(path), None).unwrap()
    }

    fn names(n: u64, first: u64, at: u64) -> Vec<Rec> {
        (0..n)
            .map(|i| name(first + i, &format!("h{:05}.example", first + i), at))
            .collect()
    }

    fn all(segs: &[Arc<Segment>]) -> Vec<Rec> {
        let mut out = Vec::new();
        for sect in Sect::ALL {
            let mut m = Merge::new(segs, sect);
            while let Some(r) = m.pull().unwrap() {
                out.push(r);
            }
        }
        out
    }

    #[test]
    fn a_store_is_merged_past_eight_deltas_and_folded_at_a_quarter() {
        let (fs, _m) = mem();
        let mut view = FeedView::empty(1, "f");
        assert_eq!(due(&view, 0), None);
        write(&fs, "/d/staging/base.seg", names(20_000, 1, 4));
        view.segs.push(open(&fs, "/d/staging/base.seg"));
        assert_eq!(due(&view, 100), None);
        // Small deltas: nothing until there are more than eight, then a merge.
        for i in 0..9u64 {
            assert_eq!(due(&view, 0), None, "{i} deltas");
            let path = format!("/d/staging/d{i}.seg");
            write(&fs, &path, names(2, 30_000 + i * 2, 5 + i));
            view.segs.push(open(&fs, &path));
        }
        assert_eq!(due(&view, 0), Some(Due::Merge));
        // Deltas at a quarter of the base's bytes: a fold.
        write(&fs, "/d/staging/big.seg", names(8000, 40_000, 20));
        view.segs.push(open(&fs, "/d/staging/big.seg"));
        assert_eq!(due(&view, 0), Some(Due::Fold));

        // Closed records count once the floor has passed every closing run of their segment.
        let mut closed = names(4000, 1, 4);
        for r in closed.iter_mut().take(1200) {
            r.removed = Some(run(9));
        }
        write(&fs, "/d/staging/closed.seg", closed);
        let mut view = FeedView::empty(1, "f");
        view.segs.push(open(&fs, "/d/staging/closed.seg"));
        assert_eq!(due(&view, 8), None);
        assert_eq!(due(&view, 9), Some(Due::Fold));
    }

    #[test]
    fn a_fold_leaves_the_segments_published_since_after_the_new_base() {
        let (fs, _m) = mem();
        let mut view = FeedView::empty(1, "f");
        let mut first = names(20, 1, 4);
        first[3].removed = Some(run(5));
        first[4].removed = Some(run(7));
        write(&fs, "/d/staging/a.seg", first);
        write(&fs, "/d/staging/b.seg", names(5, 100, 6));
        view.segs = vec![open(&fs, "/d/staging/a.seg"), open(&fs, "/d/staging/b.seg")];
        let read = view.segs.clone();
        // A run publishes while the fold works.
        write(&fs, "/d/staging/c.seg", names(2, 200, 8));
        view.segs.push(open(&fs, "/d/staging/c.seg"));

        let staging = Path::new("/d/staging");
        let mut rw = Rewrite::start(&fs, read.clone(), Path::new("/d/staging/n.seg"), staging).unwrap();
        let mut keep = kept_above(6);
        while rw.step(7, &mut keep).unwrap().is_none() {}
        assert_eq!(rw.dropped(), 1);
        let new = open(&fs, "/d/staging/n.seg");
        let after = replaced(&view, &read, Some(new.clone()), Some(6)).unwrap();
        assert_eq!(after.floor_run, 6);
        assert_eq!(after.segs.len(), 2);
        assert!(Arc::ptr_eq(&after.segs[0], &new) && Arc::ptr_eq(&after.segs[1], &view.segs[2]));
        // Everything live above the floor is as before.
        let before = all(&view.segs);
        let now = all(&after.segs);
        assert_eq!(now.len(), before.len() - 1);
        for at in 7..=9 {
            let live = |recs: &[Rec]| recs.iter().filter(|r| r.live_at(at)).count();
            assert_eq!(live(&now), live(&before), "run {at}");
        }
        // The same job cannot apply twice, nor one that read other segments.
        assert!(replaced(&after, &read, Some(new), None).is_none());
        assert!(replaced(&view, &[view.segs[0].clone(), view.segs[2].clone()], None, None).is_none());
        // A merge that left nothing removes its segments.
        assert_eq!(
            replaced(&view, &view.segs[1..], None, None).unwrap().segs.len(),
            1
        );
    }

    #[test]
    fn a_salvage_keeps_the_open_entries_it_can_still_read() {
        let (fs, m) = mem();
        // A base, a delta that closes two entries, changes one and adds some, and a third file
        // that will be unreadable.
        let mut base = names(3000, 1, 4);
        base.push(cidr(5000, "10.1.0.0/16", 4));
        write(&fs, "/d/staging/1.seg", base);
        let mut delta = names(40, 6000, 6);
        let mut closed = name(7, "h00007.example", 4);
        closed.removed = Some(run(6));
        let mut closed_too = name(2999, "h02999.example", 4);
        closed_too.removed = Some(run(6));
        let mut marked = name(9, "h00009.example", 4);
        marked.seen = Seen::Run(run(5));
        marked.dropped = Some(run(6));
        delta.extend([closed, closed_too, marked.clone()]);
        // The same rule added again under a new id after its closure.
        delta.push(name(6100, "h00007.example", 6));
        write(&fs, "/d/staging/2.seg", delta);
        write(&fs, "/d/staging/3.seg", names(10, 9000, 7));

        let whole = |fs: &FsRef| {
            let files = ["1", "2", "3", "4"]
                .iter()
                .map(|n| PathBuf::from(format!("/d/staging/{n}.seg")))
                .collect();
            let mut s = Salvager::start(
                fs,
                Path::new("/d/staging"),
                files,
                Path::new("/d/staging/out.seg"),
            );
            loop {
                if let Some(done) = s.step(1 << 20).unwrap() {
                    return done;
                }
            }
        };

        // Nothing damaged yet (the fourth file never existed): every open entry, in its newest
        // state, with its id.
        let done = whole(&fs);
        assert_eq!(done.unreadable_files, 1);
        assert_eq!(done.read, 3001 + 44 + 10);
        let got = all(&[open(&fs, "/d/staging/out.seg")]);
        assert_eq!(got.len(), 3001 - 2 + 40 + 1 + 10);
        assert_eq!(done.meta.records, got.len() as u64);
        assert!(got.iter().all(Rec::is_open));
        assert_eq!(done.open, [got.len() as u64 - 1, 1, 0]);
        assert_eq!(done.dropped_min, [Some(run(6).at), None, None]);
        assert_eq!(got.iter().find(|r| r.id == 9), Some(&marked));
        let again: Vec<u64> = got
            .iter()
            .filter(|r| r.key == "example.h00007")
            .map(|r| r.id)
            .collect();
        assert_eq!(again, [6100]);

        // The third file is cut to nothing readable and the delta loses its blocks: the base's
        // entries are all taken as open (their closures are gone), the rule added twice keeps
        // its newer entry only when that record survives.
        let path = Path::new("/d/staging/2.seg");
        let bytes = m.read(path).unwrap();
        let mut broken = bytes.clone();
        for b in broken.iter_mut().skip(8).take(bytes.len() / 2) {
            *b ^= 0x5a;
        }
        m.overwrite(path, &broken);
        m.overwrite(Path::new("/d/staging/3.seg"), b"PKSEG001");
        fs.unlink(Path::new("/d/staging/out.seg")).unwrap();
        let done = whole(&fs);
        assert_eq!(done.unreadable_files, 2);
        let got = all(&[open(&fs, "/d/staging/out.seg")]);
        assert!(got.len() >= 3001 - 2 && got.len() <= 3001 + 41);
        assert!(got.iter().all(Rec::is_open));
        // One open entry per rule, whatever was lost.
        let mut rules: Vec<(Sect, String, u16, String)> = got
            .iter()
            .map(|r| (r.sect(), r.key.clone(), r.flags, r.value_json.clone()))
            .collect();
        rules.sort();
        let before = rules.len();
        rules.dedup();
        assert_eq!(rules.len(), before);
    }
}
