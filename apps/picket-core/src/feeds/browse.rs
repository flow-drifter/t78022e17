//! The feeds module's own reads of a feed's store (docs/decisions/0003-feed-storage.md, Views
//! and readers): the entry list of the API and the export.
//!
//! Both read the feed's **accepted version**: the open entries of its current view. A run
//! publishes its changes at once, with its final transaction, or not at all, so an ingest still
//! working, a failed or cancelled one and a held or rejected run show none of their additions,
//! closures or date changes (#185). A reader takes the view once and reads everything from it.
//!
//! | read | how |
//! |---|---|
//! | the entry list | by id: the id indexes of the segments give the next ids, each read in its newest state |
//! | the entry list with a rule type or a search text | a pass in the store's order (section, then key) that stops when the page is full; the cursor is the place of the page's last entry |
//! | the export | one pass, sorted externally by (first seen, line, id) into a spool that can be read more than once |

use std::cmp::Ordering;
use std::sync::Arc;

use picket_rules::{Kind, RuleType};
use rusqlite::Connection;

use crate::entries::seg::{Pos, resume};
use crate::store::codec::{Reader, put_bytes};
use crate::store::feed::{FeedView, Registry};
use crate::store::record::{Rec, Sect, has_dnsrewrite, kind_code, kind_of, type_code, type_of};
use crate::store::sort::{Sorter, Spool, SpoolReader, SpoolWriter, temp_name};
use crate::store::view::{self, Merge};
use crate::store::{self, StoreError};

/// Memory of an export's sort.
const EXPORT_SORT_BYTES: usize = 16 << 20;
/// The fewest ids asked of each segment's id index per round of a page by id.
const ID_BATCH: usize = 64;

/// The view of feed `feed`'s accepted version; `None` when it has no entry to show: no store
/// yet, or a purge of a deleted feed with the id still waits (the deleted feed's entries are
/// not the feed's that may be created under the id meanwhile). A store that waits for its
/// rebuild fails the read.
pub fn accepted(reg: &Registry, c: &Connection, feed: &str) -> anyhow::Result<Option<Arc<FeedView>>> {
    if super::store::purge_pending(c, feed)? {
        return Ok(None);
    }
    let Some(v) = reg.live(feed) else {
        return Ok(None);
    };
    if reg.is_damaged(v.dir) {
        anyhow::bail!("the store of feed {feed} waits for its rebuild");
    }
    Ok(Some(v))
}

/// A failed read of view `v` as the caller's error; a lost or damaged file that is still the
/// store's marks the store for its rebuild on the way out.
pub fn failed(reg: &Registry, v: &FeedView, e: StoreError) -> anyhow::Error {
    if e.is_damage() && reg.found_damage(v, &e.to_string()) {
        tracing::error!(feed = %v.feed_id, error = %e, "a feed store file is damaged; the feed is rebuilt");
    }
    anyhow::Error::new(e).context(format!("the store of feed {}", v.feed_id))
}

/// Up to `limit` open entries of `v` with ids above `after`, in id order.
pub fn by_id(v: &FeedView, after: u64, limit: usize) -> store::Result<Vec<Rec>> {
    let mut out = Vec::new();
    let mut after = after;
    let mut ids: Vec<u64> = Vec::new();
    let mut part: Vec<u64> = Vec::new();
    while out.len() < limit {
        // The next ids of every segment, merged. A segment that gave a full batch may hold
        // more past its last id, so the merged ids stop at the lowest such id.
        let want = (limit - out.len()).saturating_mul(2).max(ID_BATCH);
        let mut bound = u64::MAX;
        ids.clear();
        for seg in &v.segs {
            part.clear();
            seg.ids_after(Some(after), want, &mut part)?;
            if part.len() >= want
                && let Some(last) = part.last()
            {
                bound = bound.min(*last);
            }
            ids.extend_from_slice(&part);
        }
        ids.sort_unstable();
        ids.dedup();
        ids.retain(|id| *id <= bound);
        if ids.is_empty() {
            break;
        }
        for id in &ids {
            after = *id;
            // The newest record of the entry says whether it is still open.
            if let Some(r) = view::by_id(&v.segs, *id)?
                && r.is_open()
            {
                out.push(r);
                if out.len() >= limit {
                    break;
                }
            }
        }
    }
    Ok(out)
}

/// What a filtered entry list keeps.
#[derive(Clone, Debug, Default)]
pub struct Filter {
    pub rule_type: Option<RuleType>,
    /// A text the rule as written contains, compared without regard to ASCII case.
    pub text: Option<String>,
}

impl Filter {
    fn takes(&self, r: &Rec) -> bool {
        r.is_open()
            && self.rule_type.is_none_or(|t| r.rule_type == t)
            && self
                .text
                .as_ref()
                .is_none_or(|t| picket_rules::detect::matches_literal_or_defanged(&r.raw, t))
    }

    /// The sections that can hold an entry the filter takes.
    fn sections(&self) -> &'static [Sect] {
        match self.rule_type {
            Some(RuleType::Browser) => &[Sect::Browser],
            Some(RuleType::Dns | RuleType::Ip) => &[Sect::Plain, Sect::Other, Sect::Addr],
            None => &Sect::ALL,
        }
    }
}

/// Where a filtered list stopped: the section and the place of its last entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    sect: usize,
    pos: Pos,
}

impl Place {
    fn of(r: &Rec) -> Place {
        Place {
            sect: r.sect().index(),
            pos: Pos::of(r),
        }
    }

    /// The place as a cursor's bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![u8::try_from(self.sect).unwrap_or(u8::MAX)];
        self.pos.put(&mut out);
        out
    }

    /// Reads a cursor's bytes back (`None`: not a place).
    pub fn decode(bytes: &[u8]) -> Option<Place> {
        let mut r = Reader::new(bytes);
        let sect = usize::from(r.u8().ok()?);
        Sect::ALL.get(sect)?;
        let pos = Pos::get(&mut r).ok()?;
        Some(Place { sect, pos })
    }
}

/// A page of the entries of `v` that `f` takes, after `from`, in the store's order (section,
/// then key): up to `limit` of them, and the place to go on from when there are more.
pub fn filtered(
    v: &FeedView,
    f: &Filter,
    from: Option<&Place>,
    limit: usize,
) -> store::Result<(Vec<Rec>, Option<Place>)> {
    let mut out: Vec<Rec> = Vec::new();
    let start = from.map_or(0, |p| p.sect);
    for sect in f.sections().iter().filter(|s| s.index() >= start) {
        let mut m = Merge::new(&v.segs, *sect);
        if let Some(p) = from.filter(|p| p.sect == sect.index()) {
            resume(&mut m, &p.pos)?;
        }
        while let Some(r) = m.pull()? {
            if !f.takes(&r) {
                continue;
            }
            if out.len() >= limit {
                // One more match: the page is full, and the next starts after its last entry.
                let next = out.last().map(Place::of);
                return Ok((out, next));
            }
            out.push(r);
        }
    }
    Ok((out, None))
}

/// How many entries an export of `v` lists, and the characters of their lines.
pub fn size(v: &FeedView) -> store::Result<(u64, u64)> {
    let (mut entries, mut chars) = (0u64, 0u64);
    for sect in Sect::ALL {
        let mut m = Merge::new(&v.segs, sect);
        while let Some(r) = m.pull()? {
            if r.is_open() {
                entries += 1;
                chars = chars.saturating_add(r.raw.chars().count() as u64);
            }
        }
    }
    Ok((entries, chars))
}

/// The open entry of `v` for the `dns` or `ip` rule `rule`.
pub fn entry_of(v: &FeedView, rule: &picket_rules::Rule) -> store::Result<Option<Rec>> {
    let mut at = Vec::new();
    view::at_key(&v.segs, rule.key.as_bytes(), &mut at)?;
    let value = rule.value_json();
    Ok(at.into_iter().find(|r| {
        r.is_open()
            && (r.rule_type, r.kind, r.flags) == (rule.rule_type, rule.kind, rule.flags.0)
            && r.value_json == value
    }))
}

/// One entry as an export lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    pub raw: String,
    pub rule_type: RuleType,
    pub kind: Kind,
    /// Microseconds.
    pub first_seen: i64,
    pub last_seen: i64,
}

fn bytes_cmp(a: &[u8], b: &[u8]) -> Ordering {
    a.cmp(b)
}

/// The order of [`crate::entries::EntrySource::order_page`], as bytes.
fn place_key(r: &Rec) -> Vec<u8> {
    let mut out = (r.place() ^ i64::MIN).to_be_bytes().to_vec();
    for text in [r.rule_type.as_str(), r.kind.as_str(), &r.key] {
        out.extend_from_slice(text.as_bytes());
        out.push(0);
    }
    out.extend_from_slice(&r.flags.to_be_bytes());
    out.extend_from_slice(r.value_json.as_bytes());
    out.push(0);
    out
}

/// Where an export lists an entry among those of its first-seen date: by line, then id.
pub type Position = (u64, u64);

/// The accepted entries of a view in the order an export lists them: first seen, then line,
/// then id. The `$dnsrewrite` rules among them stand in the feed's order, as that decides which
/// answers. The sorted lines are kept in a spool under `staging/`, so an export that writes
/// them twice (a MISP list and its dates) reads them twice; the spool goes with this value.
pub struct Exported {
    spool: Spool,
    /// How many entries were left out.
    pub left_out: u64,
}

impl Exported {
    /// Reads and sorts the open entries of `v`, each where `place_of` says; `None` leaves
    /// it out.
    pub fn read(
        reg: &Registry,
        v: &FeedView,
        place_of: &dyn Fn(&Rec) -> store::Result<Option<Position>>,
    ) -> store::Result<Exported> {
        let (fs, staging) = (reg.fs(), reg.staging());
        let mut sorter = Sorter::new(fs, &staging, "export", EXPORT_SORT_BYTES, bytes_cmp);
        let mut rewrites = Sorter::new(fs, &staging, "exprw", EXPORT_SORT_BYTES, bytes_cmp);
        let mut buf = Vec::new();
        let mut left_out = 0u64;
        for sect in Sect::ALL {
            let mut m = Merge::new(&v.segs, sect);
            while let Some(r) = m.pull()? {
                if !r.is_open() {
                    continue;
                }
                let Some((line, id)) = place_of(&r)? else {
                    left_out = left_out.saturating_add(1);
                    continue;
                };
                buf.clear();
                // The sort key: big-endian, a time with its sign bit flipped, so bytes order as
                // the values do. The id and the rule type make it unique.
                buf.extend_from_slice(&(r.first_seen_us() ^ i64::MIN).to_be_bytes());
                buf.extend_from_slice(&line.to_be_bytes());
                buf.extend_from_slice(&id.to_be_bytes());
                buf.push(type_code(r.rule_type));
                buf.push(kind_code(r.kind));
                buf.extend_from_slice(&v.last_seen(&r).at.to_le_bytes());
                put_bytes(&mut buf, r.raw.as_bytes());
                let rewrite = r.rule_type != RuleType::Browser && has_dnsrewrite(&r.value_json);
                buf.push(u8::from(rewrite));
                sorter.push(&buf).map_err(StoreError::scratch)?;
                if rewrite {
                    let mut placed = place_key(&r);
                    let key =
                        u32::try_from(placed.len()).or_else(|_| store::misuse("export key too large"))?;
                    placed.extend_from_slice(&buf);
                    placed.extend_from_slice(&key.to_le_bytes());
                    rewrites.push(&placed).map_err(StoreError::scratch)?;
                }
            }
        }
        let out = SpoolWriter::create(fs, staging.join(temp_name("exported")), true);
        let spool = out.and_then(|out| in_feed_order(sorter, rewrites, out));
        Ok(Exported {
            spool: spool.map_err(StoreError::scratch)?,
            left_out,
        })
    }

    /// A pass over the lines, in order.
    pub fn lines(&self) -> store::Result<Lines> {
        Ok(Lines {
            rd: self.spool.reader()?,
        })
    }
}

/// Writes the sorted lines to `out`, each position of a rewrite taken by the next one of `rewrites`.
fn in_feed_order(lines: Sorter, rewrites: Sorter, mut out: SpoolWriter) -> store::Result<Spool> {
    let (mut lines, mut rewrites) = (lines.finish()?, rewrites.finish()?);
    while let Some(line) = lines.pull()? {
        if line.last() != Some(&1) {
            out.push(line)?;
            continue;
        }
        let rewrite = rewrites.pull()?.and_then(|r| {
            let (r, key) = r.split_last_chunk::<4>()?;
            r.get(usize::try_from(u32::from_le_bytes(*key)).ok()?..)
        });
        match rewrite {
            Some(rewrite) => out.push(rewrite)?,
            None => return store::corrupt("an export lost a rewrite"),
        }
    }
    out.finish()
}

/// One pass over an export's lines.
pub struct Lines {
    rd: SpoolReader,
}

impl Lines {
    /// The next line; `None` at the end.
    pub fn pull(&mut self) -> store::Result<Option<Line>> {
        let Some(rec) = self.rd.pull()? else {
            return Ok(None);
        };
        let mut r = Reader::new(rec);
        let first_seen = i64::from_be_bytes(r.array()?) ^ i64::MIN;
        // The line number and the id only ordered the lines.
        r.array::<16>()?;
        let (Some(rule_type), Some(kind)) = (type_of(r.u8()?), kind_of(r.u8()?)) else {
            return store::corrupt("an export line of an unknown rule type or kind");
        };
        let last_seen = r.i64_le()?;
        let raw = String::from_utf8_lossy(r.len_bytes()?).into_owned();
        Ok(Some(Line {
            raw,
            rule_type,
            kind,
            first_seen,
            last_seen,
        }))
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::*;
    use crate::feeds::testkit;
    use crate::store::fs::{Fault, FsRef, MemFs, Op};
    use crate::store::record::RunRef;

    /// An export's temporary files are not the feed's: one that is damaged, or that the device
    /// can't write, fails the export and leaves the feed as it is.
    #[test]
    fn a_damaged_temporary_file_of_an_export_is_no_damage_to_the_feed() {
        let mem = MemFs::default();
        let fs: FsRef = Arc::new(mem.clone());
        let reg = Registry::new(fs, Path::new("/d"));
        let c = crate::store::control::tests::db();
        crate::store::control::load(&reg, &c).unwrap();
        // More than an export sorts in memory, and all rewrites, so both sorts write a file.
        let long = "x".repeat(64 * 1024);
        let recs = (1..=300).map(|id| Rec {
            value_json: r#"{"dnsrewrite":"192.0.2.1"}"#.into(),
            raw: long.clone(),
            ..testkit::name(id, &format!("n{id}.example"), RunRef { id: 1, at: 1 })
        });
        testkit::seed(&c, &reg, "f", Some(1), recs.collect()).unwrap();
        let v = reg.live("f").unwrap();
        let file_of = |tag: &str| -> Option<PathBuf> {
            mem.files().into_iter().find(|p| {
                let name = p.file_name().and_then(|n| n.to_str());
                p.starts_with(reg.staging()) && name.is_some_and(|n| n.starts_with(tag))
            })
        };
        let damage = |path: &Path| {
            let bytes = mem.read(path).unwrap();
            mem.overwrite(path, &vec![0; bytes.len()]);
        };

        for tag in ["export-", "exprw-"] {
            let damaged = std::cell::Cell::new(false);
            let read = Exported::read(&reg, &v, &|r| {
                if !damaged.get()
                    && let Some(path) = file_of(tag)
                {
                    damage(&path);
                    damaged.set(true);
                }
                Ok(Some((0, r.id)))
            });
            assert!(damaged.get(), "{tag} was written while the feed was read");
            let error = failed(&reg, &v, read.err().expect("a damaged file is noticed"));
            assert!(!reg.is_damaged(v.dir), "{tag}: {error:#}");
        }

        // The files are written in turn: one of each sort, then the sorted lines.
        mem.count_only(&[Op::Create]);
        for n in 0..3 {
            mem.fail_at(n, Fault::Device);
            let read = Exported::read(&reg, &v, &|r| Ok(Some((0, r.id))));
            let error = failed(&reg, &v, read.err().expect("a file that can't be written"));
            assert!(!reg.is_damaged(v.dir), "file {n}: {error:#}");
        }
        mem.heal();
        assert!(Exported::read(&reg, &v, &|r| Ok(Some((0, r.id)))).is_ok());

        // The same damage in a file of the feed's own, one not read before (the blocks are cached), is
        // the feed's.
        let rec = testkit::name(1, "a.example", RunRef { id: 2, at: 2 });
        testkit::seed(&c, &reg, "f", Some(2), vec![rec]).unwrap();
        let v = reg.live("f").unwrap();
        for path in mem.files().iter().filter(|p| p.starts_with(reg.feeds_root())) {
            damage(path);
        }
        let read = Exported::read(&reg, &v, &|r| Ok(Some((0, r.id))));
        failed(&reg, &v, read.err().expect("a damaged feed is noticed"));
        assert!(reg.is_damaged(v.dir));
    }
}
