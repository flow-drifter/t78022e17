//! The entry source over the segment store (decision 0003, Views and readers; 0060 §1).
//!
//! A feed and a run resolve to one store's view ([`Registry::resolve`]): the live store for the
//! head, else the store whose runs include that run, a deleted feed's among them. Every read
//! then works on that view's files: a lookup through the key filters, a scan as a newest-wins
//! merge of one section. Which records are live at the run is decided here, per record, as the
//! SQL source decides it per row.
//!
//! A run below the store's floor is [`Error::Unavailable`]; a store that waits for its rebuild
//! fails every read; a part that fails its checksum marks the store damaged on the way out.

use std::cell::RefCell;
use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeSet, BinaryHeap, HashMap};
use std::ops::ControlFlow;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};

use picket_rules::{Kind, Rule, RuleType};
use rusqlite::{Connection, OptionalExtension};

use super::{
    Added, Cursor, Entry, EntrySource, Error, FeedRun, Ident, KeyCursor, KeyFilter, OrderCursor, Page,
    RawLine, Result, Special,
};
use crate::store::codec::{Reader, put_bytes, put_var};
use crate::store::feed::{FeedView, Registry};
use crate::store::filter::{self, Filter};
use crate::store::fs::{FileRead, FileWrite, FsRef};
use crate::store::record::{self, Addr, Rec, Sect, feature, kind_code, kind_of, type_code, type_of};
use crate::store::segment::{SeekCache, Segment};
use crate::store::sort::{Sorted, Sorter, SorterMerge, temp_name};
use crate::store::view::{self, Merge};
use crate::store::{self, StoreError};

/// A by-id lookup costs about this many records of a sequential read: below that share of a
/// segment, the entries of a run are fetched by their ids instead of by a pass.
const BY_ID_COST: u64 = 16;
/// Memory budget of [`OrderStream`]'s external merge sort under `staging/`.
pub const ORDER_SORT_BYTES: usize = 16 << 20;
/// Maximum segment records (live or closed) [`OrderStream::step`] pulls per scanning or merging step.
pub const ORDER_SCAN_PER_STEP: usize = 200_000;
/// Maximum segment/sort records [`OrderedEntries::prepare_numeric_step`] processes per step.
pub const NUMERIC_PREPARE_PER_STEP: usize = 50_000;
/// Maximum cached IPv4 literal entries retained across all feeds in one [`OrderedEntries`] reader
/// (`262_144 * 4 B = 1 MiB` compacted in `Box<[u32]>`; transient scan uses a bounded `BTreeSet<u32>`
/// up to ~2 MiB, and over-cap feeds external-sort with [`NUMERIC_SPILL_BYTES`] into a flat 4-byte
/// staging file under `staging/` queried via O(log N) binary search).
const DEFAULT_NUMERIC_ADDR_CAP: usize = 262_144;
/// Memory budget for external-sorting an over-cap feed's reversed-IPv4 codes before spilling to a
/// flat staging file.
const NUMERIC_SPILL_BYTES: usize = 1 << 20;
/// First 12 bytes of an IPv4-mapped IPv6 address (`::ffff:0.0.0.0`).
const IPV4_MAPPED_PREFIX: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];
const IPV4_MAPPED_START: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0];

/// 1-entry timestamp formatting cache: consecutive entries of a run almost always share `first_seen_us`.
#[derive(Default)]
struct TsCache {
    last: Option<(i64, String)>,
}

impl TsCache {
    fn format(&mut self, us: i64) -> String {
        if let Some((last_us, text)) = &self.last
            && *last_us == us
        {
            return text.clone();
        }
        let text = ts_us(us);
        self.last = Some((us, text.clone()));
        text
    }
}

/// [`EntrySource`] over the registry of feed views. The connection answers one question only:
/// which ids a run reserved (`feed_runs`).
pub struct SegEntries<'c> {
    c: &'c Connection,
    reg: Arc<Registry>,
    seeks: RefCell<SeekCache>,
    ts: RefCell<TsCache>,
    report_damage: bool,
}

/// One page of [`SegEntries::feed_keys_scan`] as it fills.
struct KeyScan<'v> {
    v: &'v FeedView,
    run: i64,
    range: Option<(&'v str, &'v str)>,
    filter: KeyFilter,
    limit: usize,
    /// The records the page may examine, and those it has.
    scan: usize,
    scanned: usize,
    entries: Vec<Entry>,
}

impl KeyScan<'_> {
    /// Counts `n` records examined, re-read ones (up to the cursor, after the seek) included.
    fn count(&mut self, n: usize) {
        self.scanned = self.scanned.saturating_add(n);
    }

    /// True when the page ends here: the budget is spent, and the group is past the cursor (a
    /// page never ends on one at or before it, so every page moves its cursor forward).
    fn spent(&self, past: bool) -> bool {
        past && self.scanned >= self.scan
    }

    /// Takes a group's live records in id order, but those at or `before` the cursor, those the
    /// filter does not take and those `keep` does not; the id of the one that fills the page.
    fn take(
        &mut self,
        group: &mut Vec<Rec>,
        before: impl Fn(i64) -> bool,
        keep: impl Fn(&Rec) -> bool,
    ) -> Option<i64> {
        group.sort_by_key(|r| r.id);
        for r in group.drain(..) {
            let id = signed(r.id);
            if before(id) || !self.filter.takes(r.kind, r.flags) || !keep(&r) {
                continue;
            }
            self.entries.push(entry(self.v, r, false));
            if self.entries.len() >= self.limit {
                return Some(id);
            }
        }
        None
    }
}

impl<'c> SegEntries<'c> {
    pub fn new(c: &'c Connection, reg: Arc<Registry>) -> SegEntries<'c> {
        SegEntries {
            c,
            reg,
            seeks: RefCell::default(),
            ts: RefCell::default(),
            report_damage: true,
        }
    }

    pub(super) fn with_damage_reporting(mut self, report_damage: bool) -> Self {
        self.report_damage = report_damage;
        self
    }

    /// A store failure as the seam's error; a lost or damaged file that is still the store's
    /// marks the store for its rebuild.
    fn fail(&self, v: &FeedView, e: StoreError) -> Error {
        fail_view(&self.reg, self.report_damage, v, e)
    }

    fn st<T>(&self, v: &FeedView, r: store::Result<T>) -> Result<T> {
        r.map_err(|e| self.fail(v, e))
    }

    /// [`EntrySource::feed_keys`], stopping after `scan` merged records
    /// ([`EntrySource::feed_keys_bounded`]). Records count as a key's (or an address and key's)
    /// group is read, so a page ends on a whole group: its cursor names the group with the
    /// largest id, which skips the rest of it on resume.
    #[expect(
        clippy::too_many_arguments,
        reason = "feed_keys' arguments and the scan budget"
    )]
    fn feed_keys_scan(
        &self,
        (feed, run): FeedRun<'_>,
        rule_type: RuleType,
        range: Option<(&str, &str)>,
        filter: KeyFilter,
        cursor: Option<&KeyCursor>,
        limit: usize,
        scan: usize,
    ) -> Result<Page<KeyCursor>> {
        let Some(v) = self.view(feed, run)? else {
            return Ok(empty());
        };
        let mut page = KeyScan {
            v: &v,
            run,
            range,
            filter,
            limit,
            scan,
            scanned: 0,
            entries: Vec::new(),
        };
        // The entries without an address, by (key, id), come first; an `ip` feed's address
        // rules follow them.
        let next = if cursor.is_none_or(|c| c.ip.is_none()) {
            match self.scan_keyed(&mut page, rule_type, cursor)? {
                Some(next) => Some(next),
                None if rule_type != RuleType::Ip => None,
                None => self.scan_addresses(&mut page, cursor)?,
            }
        } else {
            self.scan_addresses(&mut page, cursor)?
        };
        Ok(Page {
            entries: page.entries,
            next,
        })
    }

    /// The keyed part of [`Self::feed_keys_scan`]: the sections hold a key's entries together,
    /// in the order of their identities, so each key's are put in id order here. The cursor
    /// that ends the page, if one does.
    fn scan_keyed(
        &self,
        page: &mut KeyScan<'_>,
        rule_type: RuleType,
        cursor: Option<&KeyCursor>,
    ) -> Result<Option<KeyCursor>> {
        let v = page.v;
        let run = page.run;
        let mut walk = Keyed::new(&v.segs, rule_type);
        let start = cursor
            .map(|c| c.key.as_str())
            .or(page.range.map(|(lo, _)| lo))
            .unwrap_or("");
        self.st(v, walk.seek(start.as_bytes()))?;
        let mut group: Vec<Rec> = Vec::new();
        while let Some(key) = self.st(v, walk.next_key(&mut group, None))? {
            if page.range.is_some_and(|(_, hi)| key.as_str() >= hi) {
                break;
            }
            // The group at the cursor's key, read again after the seek, counts but cannot end
            // this page.
            let past = cursor.is_none_or(|c| key.as_str() > c.key.as_str());
            page.count(group.len());
            group.retain(|r| r.rule_type == rule_type && r.addr.is_none() && v.live(r, run));
            let before = |id: i64| cursor.is_some_and(|c| (key.as_str(), id) <= (c.key.as_str(), c.id));
            if let Some(id) = page.take(&mut group, before, |_| true) {
                return Ok(Some(KeyCursor { ip: None, key, id }));
            }
            if page.spent(past) {
                return Ok(Some(KeyCursor {
                    ip: None,
                    key,
                    id: i64::MAX,
                }));
            }
        }
        Ok(None)
    }

    /// The address rules of [`Self::feed_keys_scan`], by (first address, last address, key,
    /// id). The cursor that ends the page, if one does.
    fn scan_addresses(
        &self,
        page: &mut KeyScan<'_>,
        cursor: Option<&KeyCursor>,
    ) -> Result<Option<KeyCursor>> {
        let v = page.v;
        let run = page.run;
        let range = page.range;
        let after = cursor.and_then(|c| c.ip.map(|ip| (ip, c.key.as_str(), c.id)));
        let mut m = Merge::with_features(&v.segs, Sect::Addr, feature::IP);
        if let Some(((first, _), _, _)) = &after {
            self.st(v, m.seek(first))?;
        }
        let mut group: Vec<Rec> = Vec::new();
        while let Some(head) = self.st(v, m.pull())? {
            let Some(addr) = head.addr else {
                page.count(1);
                continue;
            };
            let key = head.key.clone();
            group.clear();
            group.push(head);
            while self
                .st(v, m.peek())?
                .is_some_and(|r| r.addr == Some(addr) && r.key == key)
            {
                group.extend(self.st(v, m.pull())?);
            }
            // The seek goes by first address only (the blocks are indexed by it): the groups of
            // that address up to the cursor's are read again. They count, so a page reads at
            // most its budget past them, but cannot end this page. There are few: one per range
            // that starts at that address and key spelling it (a CIDR start has at most 33 in
            // IPv4, 129 in IPv6).
            let past = after.is_none_or(|(ip, k, _)| (addr, key.as_str()) > (ip, k));
            page.count(group.len());
            group.retain(|r| r.rule_type == RuleType::Ip && v.live(r, run));
            let before = |id: i64| after.is_some_and(|at| (addr, key.as_str(), id) <= at);
            let in_range = |k: &str| range.is_none_or(|(lo, hi)| k >= lo && k < hi);
            if let Some(id) = page.take(&mut group, before, |_| in_range(&key)) {
                return Ok(Some(KeyCursor {
                    ip: Some(addr),
                    key,
                    id,
                }));
            }
            if page.spent(past) {
                return Ok(Some(KeyCursor {
                    ip: Some(addr),
                    key,
                    id: i64::MAX,
                }));
            }
        }
        Ok(None)
    }

    /// The store that answers for `feed` at `run`; `None` when none does (nothing is live).
    fn view(&self, feed: &str, run: i64) -> Result<Option<Arc<FeedView>>> {
        resolve_view(&self.reg, feed, run)
    }

    /// Fails for a damaged store. A live feed's waits for its rebuild. A deleted feed's is not
    /// rebuilt (`feeds::rebuild`): what it held at `run` can no longer be read.
    fn usable(&self, v: &FeedView, feed: &str, run: i64) -> Result<()> {
        check_usable(&self.reg, v, feed, run)
    }

    /// The ids run `run` reserved for its new entries, when its row still says.
    fn id_range(&self, run: i64) -> Result<Option<(u64, u64)>> {
        let row: Option<(Option<i64>, Option<i64>)> = self
            .c
            .prepare_cached("SELECT first_id, id_count FROM feed_runs WHERE id = ?1")?
            .query_row([run], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        Ok(match row {
            Some((Some(first), Some(count))) => u64::try_from(first).ok().zip(u64::try_from(count).ok()),
            _ => None,
        })
    }
}

fn signed(v: u64) -> i64 {
    crate::util::sat_i64(v)
}

/// The storage form of a time in microseconds.
pub(crate) fn ts_us(us: i64) -> String {
    jiff::Timestamp::from_microsecond(us)
        .map(|t| crate::util::ts(&t))
        .unwrap_or_default()
}

fn fail_view(reg: &Registry, report_damage: bool, v: &FeedView, e: StoreError) -> Error {
    if report_damage && e.is_damage() && reg.found_damage(v, &e.to_string()) {
        tracing::error!(feed = %v.feed_id, error = %e, "a feed store file is damaged; the feed is rebuilt");
    }
    Error::Store(anyhow::Error::new(e).context(format!("the store of feed {}", v.feed_id)))
}

/// Scratch/staging failure during an external sort: never marks the feed store damaged.
fn staging_err(v: &FeedView, e: impl Into<anyhow::Error>) -> Error {
    Error::Store(e.into().context(format!("staging sort for feed {}", v.feed_id)))
}

fn damaged_err(v: &FeedView, feed: &str, run: i64) -> Error {
    if v.closed_run.is_some() {
        return Error::Unavailable {
            feed: feed.to_string(),
            run,
        };
    }
    Error::Store(anyhow::anyhow!(
        "the store of feed {} waits for its rebuild",
        v.feed_id
    ))
}

fn check_usable(reg: &Registry, v: &FeedView, feed: &str, run: i64) -> Result<()> {
    if reg.is_damaged(v.dir) {
        return Err(damaged_err(v, feed, run));
    }
    Ok(())
}

fn check_usable_since(reg: &Registry, v: &FeedView, feed: &str, run: i64, marks_at_open: u64) -> Result<()> {
    if reg.is_damaged(v.dir) || reg.damage_mark_count(v.dir) != marks_at_open {
        return Err(damaged_err(v, feed, run));
    }
    Ok(())
}

fn resolve_view_with_marks(reg: &Registry, feed: &str, run: i64) -> Result<Option<(Arc<FeedView>, u64)>> {
    let Some((v, damaged, marks)) = reg.resolve_with_damage(feed, run) else {
        return Ok(None);
    };
    if damaged {
        return Err(damaged_err(&v, feed, run));
    }
    if !v.readable(run) {
        return Err(Error::Unavailable {
            feed: feed.to_string(),
            run,
        });
    }
    Ok(Some((v, marks)))
}

pub(super) fn resolve_view(reg: &Registry, feed: &str, run: i64) -> Result<Option<Arc<FeedView>>> {
    Ok(resolve_view_with_marks(reg, feed, run)?.map(|(v, _)| v))
}

const fn dec_digits(n: u8) -> (usize, [u8; 3]) {
    if n < 10 {
        (1, [b'0' + n, 0, 0])
    } else if n < 100 {
        (2, [b'0' + n / 10, b'0' + n % 10, 0])
    } else {
        (3, [b'0' + n / 100, b'0' + (n / 10) % 10, b'0' + n % 10])
    }
}

const fn cmp_u8_lex_lt(a: u8, b: u8) -> bool {
    let (la, da) = dec_digits(a);
    let (lb, db) = dec_digits(b);
    let min = if la < lb { la } else { lb };
    let mut i = 0;
    while i < min {
        if da[i] != db[i] {
            return da[i] < db[i];
        }
        i += 1;
    }
    la < lb
}

const fn build_lex_tables() -> ([u8; 256], [u8; 256]) {
    let mut rank = [0u8; 256];
    let mut inv = [0u8; 256];
    let mut x = 0u8;
    loop {
        let mut r = 0u8;
        let mut y = 0u8;
        loop {
            if cmp_u8_lex_lt(y, x) {
                r += 1;
            }
            if y == u8::MAX {
                break;
            }
            y += 1;
        }
        rank[x as usize] = r;
        inv[r as usize] = x;
        if x == u8::MAX {
            break;
        }
        x += 1;
    }
    (rank, inv)
}

const LEX_TABLES: ([u8; 256], [u8; 256]) = build_lex_tables();
/// Maps each canonical decimal octet (`0..=255`) to its ASCII lexicographical rank.
/// Because `'.'` (46) < `'0'..='9'` (48..=57), big-endian `u32` order of
/// `[LEX_RANK[d], LEX_RANK[c], LEX_RANK[b], LEX_RANK[a]]` is identical to ASCII order of `"d.c.b.a"`.
const LEX_RANK: [u8; 256] = LEX_TABLES.0;
const INV_LEX_RANK: [u8; 256] = LEX_TABLES.1;

fn encode_rev_ipv4(ip: std::net::Ipv4Addr) -> u32 {
    let [a, b, c, d] = ip.octets();
    u32::from_be_bytes([
        LEX_RANK[usize::from(d)],
        LEX_RANK[usize::from(c)],
        LEX_RANK[usize::from(b)],
        LEX_RANK[usize::from(a)],
    ])
}

fn format_rev_ipv4_stack(code: u32, buf: &mut [u8; 16]) -> &str {
    let bytes = code.to_be_bytes();
    let mut len = 0usize;
    for (idx, &rank) in bytes.iter().enumerate() {
        if idx > 0 {
            buf[len] = b'.';
            len += 1;
        }
        let oct = INV_LEX_RANK[usize::from(rank)];
        let (dlen, d) = dec_digits(oct);
        buf[len..len + dlen].copy_from_slice(&d[..dlen]);
        len += dlen;
    }
    std::str::from_utf8(&buf[..len]).unwrap_or("")
}

/// True when `hi` is a reversed-name subtree upper bound (`"<prefix>/"`) whose prefix is 1 to 3
/// canonical decimal IPv4 octets — the only subtree bounds that can strictly contain reversed
/// 4-octet IPv4 literals stored in `Sect::Addr` (e.g. `"4.3/"` covering `"4.3.2.1"`).
///
/// A 4-octet key like `"0.0.0.10/"` can never have an IPv4 literal descendant because every IPv4
/// literal has exactly four octets.
fn is_numeric_subtree_hi(hi: &str) -> bool {
    let Some(prefix) = hi.strip_suffix('/') else {
        return false;
    };
    let mut octets = 0usize;
    for part in prefix.split('.') {
        octets += 1;
        if octets > 3 {
            return false;
        }
        if part.is_empty()
            || (part.len() > 1 && part.starts_with('0'))
            || !part.bytes().all(|b| b.is_ascii_digit())
            || part.parse::<u8>().is_err()
        {
            return false;
        }
    }
    octets >= 1
}

/// Sorted, deduplicated 4-byte big-endian reversed-IPv4 codes stored in a flat staging file.
/// Opens the file per query (holding zero file descriptors when idle) and unlinks on drop.
struct SpilledNumericCodes {
    fs: FsRef,
    path: PathBuf,
    len: usize,
}

impl Drop for SpilledNumericCodes {
    fn drop(&mut self) {
        #[expect(clippy::let_underscore_must_use, reason = "best-effort staging cleanup")]
        let _ = self.fs.unlink(&self.path);
    }
}

impl SpilledNumericCodes {
    fn read_code(file: &dyn FileRead, idx: usize) -> store::Result<u32> {
        let mut buf = [0u8; 4];
        file.read_at((idx as u64) * 4, &mut buf)?;
        Ok(u32::from_be_bytes(buf))
    }

    fn first_gt(&self, file: &dyn FileRead, after: &str, stack: &mut [u8; 16]) -> store::Result<usize> {
        let (mut lo, mut hi) = (0usize, self.len);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let code = Self::read_code(file, mid)?;
            if format_rev_ipv4_stack(code, stack) <= after {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        Ok(lo)
    }

    fn collect_range(
        &self,
        (after, hi, limit): (&str, &str, usize),
        top_codes: &mut BTreeSet<u32>,
        stack: &mut [u8; 16],
    ) -> store::Result<()> {
        if self.len == 0 || limit == 0 {
            return Ok(());
        }
        let file = self.fs.open(&self.path)?;
        let mut pos = self.first_gt(file.as_ref(), after, stack)?;
        let mut chunk = [0u8; 4096];
        while pos < self.len {
            let take = (self.len - pos).min(chunk.len() / 4);
            let bytes = take * 4;
            file.read_at((pos as u64) * 4, &mut chunk[..bytes])?;
            for &raw in chunk[..bytes].as_chunks::<4>().0 {
                let code = u32::from_be_bytes(raw);
                if format_rev_ipv4_stack(code, stack) >= hi {
                    return Ok(());
                }
                if top_codes.len() == limit && top_codes.last().is_some_and(|&max| code >= max) {
                    return Ok(());
                }
                if top_codes.insert(code) && top_codes.len() > limit {
                    top_codes.pop_last();
                }
            }
            pos += take;
        }
        Ok(())
    }
}

struct SpilledNumericWriter {
    fs: FsRef,
    path: PathBuf,
    out: Option<Mutex<Box<dyn FileWrite>>>,
    buf: Vec<u8>,
    last: Option<u32>,
    len: usize,
}

impl SpilledNumericWriter {
    fn create(fs: &FsRef, dir: &std::path::Path) -> store::Result<SpilledNumericWriter> {
        fs.create_dir_all(dir)?;
        let path = dir.join(temp_name("numaddr-flat"));
        let out = fs.create(&path)?;
        Ok(SpilledNumericWriter {
            fs: fs.clone(),
            path,
            out: Some(Mutex::new(out)),
            buf: Vec::with_capacity(64 * 1024),
            last: None,
            len: 0,
        })
    }

    fn push_code(&mut self, code: u32) -> store::Result<()> {
        if self.last == Some(code) {
            return Ok(());
        }
        self.last = Some(code);
        self.buf.extend_from_slice(&code.to_be_bytes());
        self.len += 1;
        if self.buf.len() >= 64 * 1024 {
            self.flush_buf()?;
        }
        Ok(())
    }

    fn flush_buf(&mut self) -> store::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        if let Some(mtx) = self.out.as_mut() {
            let w = mtx.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner);
            w.write_all(&self.buf)?;
        }
        self.buf.clear();
        Ok(())
    }

    fn finish(mut self) -> store::Result<SpilledNumericCodes> {
        self.flush_buf()?;
        if let Some(mut mtx) = self.out.take() {
            let w = mtx.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner);
            w.flush()?;
        }
        let path = std::mem::take(&mut self.path);
        Ok(SpilledNumericCodes {
            fs: self.fs.clone(),
            path,
            len: self.len,
        })
    }
}

impl Drop for SpilledNumericWriter {
    fn drop(&mut self) {
        self.out = None;
        if !self.path.as_os_str().is_empty() {
            #[expect(clippy::let_underscore_must_use, reason = "best-effort staging cleanup")]
            let _ = self.fs.unlink(&self.path);
        }
    }
}

fn is_ipv4_literal_record(r: &Rec) -> bool {
    if r.kind == Kind::IpLiteral {
        return true;
    }
    if r.kind != Kind::Badfilter {
        return false;
    }
    Rule::from_stored(
        r.rule_type.as_str(),
        r.kind.as_str(),
        &r.key,
        r.flags,
        &r.value_json,
    )
    .is_ok_and(|rule| rule.key_kind() == Kind::IpLiteral)
}

fn code_be_cmp(a: &[u8], b: &[u8]) -> Ordering {
    a.cmp(b)
}

enum NumericBuildPhase {
    Scanning {
        merge: Merge,
        buf: BTreeSet<u32>,
        sorter: Option<Sorter>,
    },
    /// Resumable bounded transfer from the in-memory `BTreeSet` into the external `Sorter`.
    Spilling {
        merge: Merge,
        buf: BTreeSet<u32>,
        sorter: Sorter,
    },
    /// Resumable bounded compaction from `BTreeSet` into a compact `Box<[u32]>`.
    FinalizingCache {
        buf: BTreeSet<u32>,
        out: Vec<u32>,
    },
    /// Resumable bounded write of a `BTreeSet` directly to a flat staging file.
    FinalizingSpill {
        buf: BTreeSet<u32>,
        writer: SpilledNumericWriter,
    },
    Merging(Box<SorterMerge>),
    Writing {
        sorted: Sorted,
        writer: SpilledNumericWriter,
    },
}

/// Resumable, memory-bounded builder for one feed's reversed-IPv4 literal index.
struct NumericBuilder {
    view: Arc<FeedView>,
    run: i64,
    in_mem_cap: usize,
    phase: NumericBuildPhase,
}

impl NumericBuilder {
    fn empty_phase() -> NumericBuildPhase {
        NumericBuildPhase::Scanning {
            merge: Merge::streaming(&[], Sect::Addr),
            buf: BTreeSet::new(),
            sorter: None,
        }
    }

    fn start(
        reg: &Registry,
        report_damage: bool,
        view: Arc<FeedView>,
        run: i64,
        in_mem_cap: usize,
    ) -> Result<NumericBuilder> {
        let mut merge = Merge::streaming_with_features(&view.segs, Sect::Addr, feature::IP);
        merge
            .seek(&IPV4_MAPPED_START)
            .map_err(|e| fail_view(reg, report_damage, &view, e))?;
        Ok(NumericBuilder {
            view,
            run,
            in_mem_cap,
            phase: NumericBuildPhase::Scanning {
                merge,
                buf: BTreeSet::new(),
                sorter: None,
            },
        })
    }

    /// Entries reserved against the reader's `numeric_addr_cap` while this builder is active.
    fn reserved_cap(&self) -> usize {
        match &self.phase {
            NumericBuildPhase::Scanning { sorter: None, .. } => self.in_mem_cap,
            NumericBuildPhase::FinalizingCache { buf, out } => buf.len().saturating_add(out.len()),
            NumericBuildPhase::Spilling { buf, .. } | NumericBuildPhase::FinalizingSpill { buf, .. } => {
                buf.len()
            }
            NumericBuildPhase::Scanning { sorter: Some(_), .. }
            | NumericBuildPhase::Merging(_)
            | NumericBuildPhase::Writing { .. } => 0,
        }
    }

    fn new_sorter(reg: &Registry, view: &FeedView, first_code: u32) -> Result<Sorter> {
        let mut sr = Sorter::new(
            reg.fs(),
            &reg.staging(),
            "numaddr",
            NUMERIC_SPILL_BYTES,
            code_be_cmp,
        );
        sr.push(&first_code.to_be_bytes())
            .map_err(|e| staging_err(view, e))?;
        Ok(sr)
    }

    fn record_scanned_code(
        reg: &Registry,
        view: &FeedView,
        in_mem_cap: usize,
        buf: &mut BTreeSet<u32>,
        sorter: &mut Option<Sorter>,
        code: u32,
    ) -> Result<Option<u32>> {
        if let Some(sr) = sorter.as_mut() {
            sr.push(&code.to_be_bytes()).map_err(|e| staging_err(view, e))?;
            return Ok(None);
        }
        if buf.contains(&code) {
            return Ok(None);
        }
        if buf.len() >= in_mem_cap {
            if buf.is_empty() {
                *sorter = Some(Self::new_sorter(reg, view, code)?);
                return Ok(None);
            }
            return Ok(Some(code));
        }
        buf.insert(code);
        Ok(None)
    }

    fn finish_scanning(
        &mut self,
        reg: &Registry,
        work: usize,
        budget: usize,
    ) -> Result<(usize, Option<NumericAddrEntry>)> {
        let NumericBuildPhase::Scanning { buf, sorter, .. } = &mut self.phase else {
            return Ok((work, None));
        };
        if let Some(sr) = sorter.take() {
            let sm = sr.into_merge().map_err(|e| staging_err(&self.view, e))?;
            self.phase = NumericBuildPhase::Merging(Box::new(sm));
            return Ok((work, None));
        }
        let distinct = std::mem::take(buf);
        if distinct.is_empty() {
            return Ok((work, Some(NumericAddrEntry::Cached(Box::default()))));
        }
        if distinct.len() > self.in_mem_cap {
            let writer = SpilledNumericWriter::create(reg.fs(), &reg.staging())
                .map_err(|e| staging_err(&self.view, e))?;
            self.phase = NumericBuildPhase::FinalizingSpill {
                buf: distinct,
                writer,
            };
            return Ok((work, None));
        }
        let cap = distinct.len();
        self.phase = NumericBuildPhase::FinalizingCache {
            buf: distinct,
            out: Vec::with_capacity(cap),
        };
        if work < budget {
            let (extra, entry) = self.step_finalizing_cache(budget - work);
            return Ok((work + extra, entry));
        }
        Ok((work, None))
    }

    fn step_scanning(
        &mut self,
        reg: &Registry,
        report_damage: bool,
        budget: usize,
    ) -> Result<(usize, Option<NumericAddrEntry>)> {
        let NumericBuildPhase::Scanning { merge, buf, sorter } = &mut self.phase else {
            return Ok((0, None));
        };
        let mut work = 0usize;
        let mut done = false;
        let mut start_spill: Option<u32> = None;
        while work < budget {
            let Some(r) = merge
                .pull()
                .map_err(|e| fail_view(reg, report_damage, &self.view, e))?
            else {
                done = true;
                break;
            };
            work += 1;
            let Some((first, _)) = r.addr else {
                continue;
            };
            if first[..12] != IPV4_MAPPED_PREFIX {
                done = true;
                break;
            }
            if r.rule_type != RuleType::Ip || !self.view.live(&r, self.run) || !is_ipv4_literal_record(&r) {
                continue;
            }
            let Ok(ip) = r.key.parse::<std::net::Ipv4Addr>() else {
                continue;
            };
            start_spill = Self::record_scanned_code(
                reg,
                &self.view,
                self.in_mem_cap,
                buf,
                sorter,
                encode_rev_ipv4(ip),
            )?;
            if start_spill.is_some() {
                break;
            }
        }
        if let Some(code) = start_spill {
            let sr = Self::new_sorter(reg, &self.view, code)?;
            let NumericBuildPhase::Scanning { merge, buf, .. } =
                std::mem::replace(&mut self.phase, Self::empty_phase())
            else {
                return Ok((work, None));
            };
            self.phase = NumericBuildPhase::Spilling {
                merge,
                buf,
                sorter: sr,
            };
            return Ok((work, None));
        }
        if !done {
            return Ok((work, None));
        }
        self.finish_scanning(reg, work, budget)
    }

    fn step_spilling(&mut self, budget: usize) -> Result<(usize, Option<NumericAddrEntry>)> {
        let NumericBuildPhase::Spilling { buf, sorter, .. } = &mut self.phase else {
            return Ok((0, None));
        };
        let mut work = 0usize;
        while work < budget {
            let Some(code) = buf.pop_first() else {
                let NumericBuildPhase::Spilling { merge, sorter, .. } =
                    std::mem::replace(&mut self.phase, Self::empty_phase())
                else {
                    return Ok((work, None));
                };
                self.phase = NumericBuildPhase::Scanning {
                    merge,
                    buf: BTreeSet::new(),
                    sorter: Some(sorter),
                };
                return Ok((work, None));
            };
            work += 1;
            sorter
                .push(&code.to_be_bytes())
                .map_err(|e| staging_err(&self.view, e))?;
        }
        Ok((work, None))
    }

    fn step_finalizing_cache(&mut self, budget: usize) -> (usize, Option<NumericAddrEntry>) {
        let NumericBuildPhase::FinalizingCache { buf, out } = &mut self.phase else {
            return (0, None);
        };
        let mut work = 0usize;
        while work < budget {
            let Some(code) = buf.pop_first() else {
                let NumericBuildPhase::FinalizingCache { out, .. } =
                    std::mem::replace(&mut self.phase, Self::empty_phase())
                else {
                    return (work, None);
                };
                return (work, Some(NumericAddrEntry::Cached(out.into_boxed_slice())));
            };
            work += 1;
            out.push(code);
        }
        (work, None)
    }

    fn step_finalizing_spill(&mut self, budget: usize) -> Result<(usize, Option<NumericAddrEntry>)> {
        let NumericBuildPhase::FinalizingSpill { buf, writer } = &mut self.phase else {
            return Ok((0, None));
        };
        let mut work = 0usize;
        while work < budget {
            let Some(code) = buf.pop_first() else {
                let NumericBuildPhase::FinalizingSpill { writer, .. } =
                    std::mem::replace(&mut self.phase, Self::empty_phase())
                else {
                    return Ok((work, None));
                };
                let spilled = writer.finish().map_err(|e| staging_err(&self.view, e))?;
                return Ok((work, Some(NumericAddrEntry::Spilled(spilled))));
            };
            work += 1;
            writer.push_code(code).map_err(|e| staging_err(&self.view, e))?;
        }
        Ok((work, None))
    }

    fn step_writing(&mut self, budget: usize) -> Result<(usize, Option<NumericAddrEntry>)> {
        let NumericBuildPhase::Writing { sorted, writer } = &mut self.phase else {
            return Ok((0, None));
        };
        let mut work = 0usize;
        while work < budget {
            let Some(rec) = sorted.pull().map_err(|e| staging_err(&self.view, e))? else {
                let NumericBuildPhase::Writing { writer, .. } =
                    std::mem::replace(&mut self.phase, Self::empty_phase())
                else {
                    return Ok((work, None));
                };
                let spilled = writer.finish().map_err(|e| staging_err(&self.view, e))?;
                return Ok((work, Some(NumericAddrEntry::Spilled(spilled))));
            };
            work += 1;
            if rec.len() != 4 {
                return Err(staging_err(
                    &self.view,
                    store::StoreError::Corrupt("numeric index code length".into()),
                ));
            }
            let code = u32::from_be_bytes([rec[0], rec[1], rec[2], rec[3]]);
            writer.push_code(code).map_err(|e| staging_err(&self.view, e))?;
        }
        Ok((work, None))
    }

    fn step(
        &mut self,
        reg: &Registry,
        report_damage: bool,
        budget: usize,
    ) -> Result<(usize, Option<NumericAddrEntry>)> {
        let budget = budget.max(1);
        match &mut self.phase {
            NumericBuildPhase::Scanning { .. } => self.step_scanning(reg, report_damage, budget),
            NumericBuildPhase::Spilling { .. } => self.step_spilling(budget),
            NumericBuildPhase::FinalizingCache { .. } => Ok(self.step_finalizing_cache(budget)),
            NumericBuildPhase::FinalizingSpill { .. } => self.step_finalizing_spill(budget),
            NumericBuildPhase::Merging(sm) => {
                match sm.step(budget).map_err(|e| staging_err(&self.view, e))? {
                    None => Ok((budget, None)),
                    Some(sorted) => {
                        let writer = SpilledNumericWriter::create(reg.fs(), &reg.staging())
                            .map_err(|e| staging_err(&self.view, e))?;
                        self.phase = NumericBuildPhase::Writing { sorted, writer };
                        Ok((budget.min(1), None))
                    }
                }
            }
            NumericBuildPhase::Writing { .. } => self.step_writing(budget),
        }
    }
}

enum NumericAddrEntry {
    /// Resumable in-progress scan/sort/spill for this feed.
    Building(Box<NumericBuilder>),
    /// Sorted, deduplicated compact reversed-IPv4 codes (4 bytes per entry, exact capacity).
    Cached(Box<[u32]>),
    /// Feed exceeded the reader's in-memory cap; sorted unique codes live in a flat staging file.
    Spilled(SpilledNumericCodes),
}

/// A record of `v` as the seam's entry, borrowing `r` and formatting `first_seen_at` via `ts`.
fn entry_ref(v: &FeedView, r: &Rec, with_raw: bool, ts: &mut TsCache) -> Entry {
    Entry {
        id: signed(r.id),
        feed: v.origin_id.clone(),
        rule_type: r.rule_type,
        kind: r.kind,
        flags: r.flags,
        line_no: r.line_no.map(signed),
        place: r.place(),
        first_seen_at: ts.format(r.first_seen_us()),
        first_run: signed(r.first_run.id),
        removed_run: r.removed.map(|x| x.id).or(v.closed_run).map(signed),
        ip: r.addr,
        raw: with_raw.then(|| r.raw.clone()),
        key: r.key.clone(),
        value_json: r.value_json.clone(),
    }
}

/// A record of `v` as the seam's entry. An entry of a deleted feed's store that was open when
/// the feed went was closed by the deletion.
fn entry(v: &FeedView, r: Rec, with_raw: bool) -> Entry {
    Entry {
        id: signed(r.id),
        feed: v.origin_id.clone(),
        rule_type: r.rule_type,
        kind: r.kind,
        flags: r.flags,
        line_no: r.line_no.map(signed),
        place: r.place(),
        first_seen_at: ts_us(r.first_seen_us()),
        first_run: signed(r.first_run.id),
        removed_run: r.removed.map(|x| x.id).or(v.closed_run).map(signed),
        ip: r.addr,
        raw: with_raw.then_some(r.raw),
        key: r.key,
        value_json: r.value_json,
    }
}

fn empty<C>() -> Page<C> {
    Page {
        entries: Vec::new(),
        next: None,
    }
}

/// A place in a section's order: the identity and id of the record a scan stopped after.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Pos {
    addr: Option<Addr>,
    key: Vec<u8>,
    rule_type: u8,
    kind: u8,
    flags: u16,
    value: Vec<u8>,
    id: u64,
}

impl Pos {
    pub(crate) fn of(r: &Rec) -> Pos {
        Pos {
            addr: r.addr,
            key: r.key.as_bytes().to_vec(),
            rule_type: type_code(r.rule_type),
            kind: kind_code(r.kind),
            flags: r.flags,
            value: r.value_json.as_bytes().to_vec(),
            id: r.id,
        }
    }

    /// This place against a record, in the order of the record's section.
    fn against(&self, r: &Rec) -> Ordering {
        record::Ident {
            addr: self.addr.as_ref(),
            key: &self.key,
            rule_type: self.rule_type,
            kind: self.kind,
            flags: self.flags,
            value: &self.value,
        }
        .order(&r.ident())
        .then(self.id.cmp(&r.id))
    }

    /// What a cursor seeks by: the first address in the address section, else the key.
    fn lead(&self) -> &[u8] {
        match &self.addr {
            Some((first, _)) => first.as_slice(),
            None => self.key.as_slice(),
        }
    }

    pub(crate) fn put(&self, out: &mut Vec<u8>) {
        match &self.addr {
            Some((first, last)) => {
                out.push(1);
                out.extend_from_slice(first);
                out.extend_from_slice(last);
            }
            None => out.push(0),
        }
        put_bytes(out, &self.key);
        out.push(self.rule_type);
        out.push(self.kind);
        out.extend_from_slice(&self.flags.to_le_bytes());
        put_bytes(out, &self.value);
        put_var(out, self.id);
    }

    pub(crate) fn get(r: &mut Reader<'_>) -> store::Result<Pos> {
        let addr = match r.u8()? {
            0 => None,
            _ => Some((r.array::<16>()?, r.array::<16>()?)),
        };
        Ok(Pos {
            addr,
            key: r.len_bytes()?.to_vec(),
            rule_type: r.u8()?,
            kind: r.u8()?,
            flags: u16::from_le_bytes(r.array()?),
            value: r.len_bytes()?.to_vec(),
            id: r.var()?,
        })
    }
}

fn foreign_cursor() -> Error {
    Error::Store(anyhow::anyhow!("a cursor of another entry source"))
}

/// Where a scan of changed entries is: a store, a section, and the record it stopped after.
fn changed_cursor(c: &Cursor) -> store::Result<(u64, usize, Option<Pos>)> {
    let mut r = Reader::new(&c.0);
    if r.u8()? != CUR_CHANGED {
        return store::corrupt("not a cursor of this scan");
    }
    let dir = r.var()?;
    let sect = r.var_usize()?;
    let pos = match r.u8()? {
        0 => None,
        _ => Some(Pos::get(&mut r)?),
    };
    Ok((dir, sect, pos))
}

/// Moves a merge to the first record after `pos`.
pub(crate) fn resume(m: &mut Merge, pos: &Pos) -> store::Result<()> {
    m.seek(pos.lead())?;
    while m.peek()?.is_some_and(|r| pos.against(r) != Ordering::Less) {
        m.pull()?;
    }
    Ok(())
}

/// The keyed sections of a store (the browser section, or the two a `dns` or `ip` rule
/// without an address may be in) as one stream of keys.
struct Keyed {
    merges: Vec<Merge>,
}

enum KeyedLiveNext {
    Live(String),
    Dead(String),
    AtOrPastHi(String),
    End,
}

impl Keyed {
    fn new(segs: &[Arc<Segment>], rule_type: RuleType) -> Keyed {
        let (sects, features): (&[Sect], u8) = match rule_type {
            RuleType::Browser => (&[Sect::Browser], 0),
            RuleType::Dns => (&[Sect::Plain, Sect::Other], feature::DNS),
            RuleType::Ip => (&[Sect::Plain, Sect::Other], feature::IP),
        };
        Keyed {
            merges: sects
                .iter()
                .map(|s| Merge::with_features(segs, *s, features))
                .collect(),
        }
    }

    fn seek(&mut self, key: &[u8]) -> store::Result<()> {
        for m in &mut self.merges {
            m.seek(key)?;
        }
        Ok(())
    }

    /// Parks the merges ([`Merge::park`]) while the walk stands idle.
    fn park(&mut self) {
        for m in &mut self.merges {
            m.park();
        }
    }

    /// Bytes of the decoded blocks the walk holds.
    fn block_bytes(&self) -> usize {
        self.merges.iter().map(Merge::block_bytes).sum()
    }

    fn peek_key(&mut self) -> store::Result<Option<String>> {
        let mut key: Option<String> = None;
        for m in &mut self.merges {
            if let Some(r) = m.peek()?
                && key.as_ref().is_none_or(|k| r.key < *k)
            {
                key = Some(r.key.clone());
            }
        }
        Ok(key)
    }

    /// Streams the next key strictly below `hi` without retaining its record history, reporting
    /// whether any DNS record at that key is live at `run`, or returning the peeked key `>= hi`
    /// without advancing past it.
    fn next_dns_live_bounded(&mut self, view: &FeedView, run: i64, hi: &str) -> store::Result<KeyedLiveNext> {
        let Some(key) = self.peek_key()? else {
            return Ok(KeyedLiveNext::End);
        };
        if key.as_str() >= hi {
            return Ok(KeyedLiveNext::AtOrPastHi(key));
        }
        let mut live = false;
        for m in &mut self.merges {
            while m.peek()?.is_some_and(|r| r.key == key) {
                if let Some(r) = m.pull()?
                    && !live
                    && r.rule_type == RuleType::Dns
                    && view.live(&r, run)
                {
                    live = true;
                }
            }
        }
        if live {
            Ok(KeyedLiveNext::Live(key))
        } else {
            Ok(KeyedLiveNext::Dead(key))
        }
    }

    /// The records under the next key into `out`; `None` at the end.
    fn next_key(&mut self, out: &mut Vec<Rec>, before: Option<&str>) -> store::Result<Option<String>> {
        out.clear();
        let mut key: Option<String> = None;
        for m in &mut self.merges {
            if let Some(r) = m.peek()?
                && key.as_ref().is_none_or(|k| r.key < *k)
            {
                key = Some(r.key.clone());
            }
        }
        let Some(key) = key else {
            return Ok(None);
        };
        if before.is_some_and(|hi| key.as_str() >= hi) {
            return Ok(None);
        }
        for m in &mut self.merges {
            while m.peek()?.is_some_and(|r| r.key == key) {
                out.extend(m.pull()?);
            }
        }
        Ok(Some(key))
    }
}

/// The sort key of [`EntrySource::order_page`].
fn order_key(e: &Entry) -> (i64, &'static str, &'static str, &str, i64, &str, i64) {
    (
        e.place,
        e.rule_type.as_str(),
        e.kind.as_str(),
        &e.key,
        i64::from(e.flags),
        &e.value_json,
        e.id,
    )
}

const CUR_ADDR: u8 = b'a';
const CUR_CHANGED: u8 = b'c';

impl EntrySource for SegEntries<'_> {
    fn at_key(
        &self,
        feeds: &[FeedRun<'_>],
        key: &str,
        with_raw: bool,
        f: &mut dyn FnMut(usize, Entry) -> ControlFlow<()>,
    ) -> Result<()> {
        let kb = key.as_bytes();
        let hash = filter::key_hash(kb);
        let addr = view::key_address(kb).map(|first| (first, filter::key_hash(&first)));
        // Several pairs may name one store (a feed at two runs): it is read once in O(1).
        let mut read: HashMap<u64, Vec<Rec>> = HashMap::new();
        for (i, (feed, run)) in feeds.iter().enumerate() {
            let Some(v) = self.view(feed, *run)? else {
                continue;
            };
            if let std::collections::hash_map::Entry::Vacant(slot) = read.entry(v.dir) {
                let mut recs = Vec::new();
                // Release `seeks` borrow immediately after reading so re-entrant callbacks never panic.
                let res = {
                    let mut seeks = self.seeks.borrow_mut();
                    view::at_key_hashed(&mut seeks, &v.segs, kb, hash, addr, None, &mut recs)
                };
                self.st(&v, res)?;
                slot.insert(recs);
            }
            if let Some(recs) = read.get(&v.dir) {
                for r in recs {
                    if !v.live(r, *run) {
                        continue;
                    }
                    // Release `ts` borrow before invoking `f` so re-entrant callbacks never panic.
                    let e = {
                        let mut ts = self.ts.borrow_mut();
                        entry_ref(&v, r, with_raw, &mut ts)
                    };
                    if f(i, e).is_break() {
                        return Ok(());
                    }
                }
            }
        }
        Ok(())
    }

    fn at_key_stream(
        &self,
        feeds: &[FeedRun<'_>],
        key: &str,
        with_raw: bool,
        f: &mut dyn FnMut(usize, Entry) -> ControlFlow<()>,
    ) -> Result<()> {
        let first = picket_rules::ip::IpRange::parse(key).map(|r| r.first_bytes());
        for (i, (feed, run)) in feeds.iter().enumerate() {
            let Some(v) = self.view(feed, *run)? else { continue };
            for sect in [Sect::Plain, Sect::Other, Sect::Addr] {
                let lead = if sect == Sect::Addr {
                    let Some(first) = first.as_ref() else { continue };
                    first.as_slice()
                } else {
                    key.as_bytes()
                };
                let mut merge = Merge::new(&v.segs, sect);
                self.st(&v, merge.seek(lead))?;
                while let Some(r) = self.st(&v, merge.pull())? {
                    let here = if sect == Sect::Addr {
                        r.addr.as_ref().is_some_and(|(addr, _)| addr.as_slice() == lead)
                    } else {
                        r.key.as_bytes() == lead
                    };
                    if !here {
                        break;
                    }
                    if r.key == key
                        && r.rule_type != RuleType::Browser
                        && v.live(&r, *run)
                        && f(i, entry(&v, r, with_raw)).is_break()
                    {
                        return Ok(());
                    }
                }
            }
        }
        Ok(())
    }

    fn ip_at(
        &self,
        feeds: &[FeedRun<'_>],
        first: &[u8; 16],
        with_raw: bool,
        f: &mut dyn FnMut(usize, Entry) -> ControlFlow<()>,
    ) -> Result<()> {
        let mut read: Vec<(u64, Vec<Rec>)> = Vec::new();
        for (i, (feed, run)) in feeds.iter().enumerate() {
            let Some(v) = self.view(feed, *run)? else {
                continue;
            };
            if !read.iter().any(|(dir, _)| *dir == v.dir) {
                let mut recs = Vec::new();
                self.st(&v, view::at_addr(&v.segs, first, &mut recs))?;
                read.push((v.dir, recs));
            }
            let recs = read.iter().find(|(dir, _)| *dir == v.dir).map(|(_, r)| r);
            for r in recs.into_iter().flatten() {
                if r.rule_type == RuleType::Ip
                    && v.live(r, *run)
                    && f(i, entry(&v, r.clone(), with_raw)).is_break()
                {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    fn feed_keys(
        &self,
        feed: FeedRun<'_>,
        rule_type: RuleType,
        range: Option<(&str, &str)>,
        filter: KeyFilter,
        cursor: Option<&KeyCursor>,
        limit: usize,
    ) -> Result<Page<KeyCursor>> {
        self.feed_keys_scan(feed, rule_type, range, filter, cursor, limit, usize::MAX)
    }

    fn feed_keys_bounded(
        &self,
        feed: FeedRun<'_>,
        rule_type: RuleType,
        range: Option<(&str, &str)>,
        filter: KeyFilter,
        cursor: Option<&KeyCursor>,
        limit: usize,
        scan: usize,
    ) -> Result<Page<KeyCursor>> {
        self.feed_keys_scan(feed, rule_type, range, filter, cursor, limit, scan.max(1))
    }

    fn keys_between(
        &self,
        feeds: &[FeedRun<'_>],
        after: &str,
        hi: &str,
        limit: usize,
    ) -> Result<Vec<String>> {
        if limit == 0 || after >= hi {
            return Ok(Vec::new());
        }
        let mut resolved: Vec<(Arc<FeedView>, i64)> = Vec::with_capacity(feeds.len());
        for (feed, run) in feeds {
            if let Some(v) = self.view(feed, *run)? {
                resolved.push((v, *run));
            }
        }
        let mut cache = self.seeks.borrow_mut();
        keys_between_heap(
            &self.reg,
            self.report_damage,
            &mut cache,
            &resolved,
            after,
            hi,
            limit,
        )
    }

    fn special(
        &self,
        (feed, run): FeedRun<'_>,
        sel: Special,
        f: &mut dyn FnMut(Entry) -> ControlFlow<()>,
    ) -> Result<()> {
        let Some(v) = self.view(feed, run)? else {
            return Ok(());
        };
        // Where the entries a selector takes are, and the block feature every one of them has.
        let (sects, features): (&[Sect], u8) = match sel {
            Special::Patterns => (&[Sect::Other], feature::PATTERN | feature::BADFILTER),
            Special::IpRules => (&[Sect::Addr], 0),
            Special::Rewrites => (&[Sect::Other, Sect::Addr], feature::CONDITION),
            Special::Entities => (&[Sect::Other, Sect::Addr], feature::ENTITY),
            Special::Exceptions => (&[Sect::Other, Sect::Addr], feature::ALLOW),
            Special::Badfilters => (&[Sect::Other, Sect::Addr], feature::BADFILTER),
            Special::NumericKeys => (&[Sect::Plain, Sect::Other, Sect::Addr], feature::DNS),
            Special::HostMappings => (&[Sect::Other, Sect::Addr], feature::MAPPING),
            Special::Conditions => (&[Sect::Other, Sect::Addr], feature::CONDITION),
        };
        for sect in sects {
            let mut m = Merge::with_features(&v.segs, *sect, features);
            // Keys that start with a digit are one range of a keyed section.
            let digits = sel == Special::NumericKeys && *sect != Sect::Addr;
            if digits {
                self.st(&v, m.seek(b"0"))?;
            }
            while let Some(r) = self.st(&v, m.pull())? {
                if digits && r.key.as_bytes() >= b":".as_slice() {
                    break;
                }
                if !v.live(&r, run) {
                    continue;
                }
                let e = entry(&v, r, false);
                if sel.takes(&e) && f(e).is_break() {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    fn ip_scan(
        &self,
        (feed, run): FeedRun<'_>,
        cursor: Option<&Cursor>,
        limit: usize,
    ) -> Result<Page<Cursor>> {
        let Some(v) = self.view(feed, run)? else {
            return Ok(empty());
        };
        let mut m = Merge::new(&v.segs, Sect::Addr);
        if let Some(c) = cursor {
            let mut r = Reader::new(&c.0);
            if r.u8().ok() != Some(CUR_ADDR) {
                return Err(foreign_cursor());
            }
            let pos = Pos::get(&mut r).map_err(|_| foreign_cursor())?;
            self.st(&v, resume(&mut m, &pos))?;
        }
        let mut entries = Vec::new();
        let mut last = None;
        while entries.len() < limit {
            let Some(r) = self.st(&v, m.pull())? else {
                return Ok(Page { entries, next: None });
            };
            if r.rule_type != RuleType::Browser && v.live(&r, run) {
                last = Some(Pos::of(&r));
                entries.push(entry(&v, r, false));
            }
        }
        Ok(Page {
            entries,
            next: Some(match last {
                Some(pos) => {
                    let mut out = vec![CUR_ADDR];
                    pos.put(&mut out);
                    Cursor(out)
                }
                None => cursor.cloned().unwrap_or_default(),
            }),
        })
    }

    fn order_page(
        &self,
        (feed, run): FeedRun<'_>,
        cursor: Option<&OrderCursor>,
        limit: usize,
    ) -> Result<Page<OrderCursor>> {
        let Some(v) = self.view(feed, run)? else {
            return Ok(empty());
        };
        let after = cursor.map(|c| {
            (
                c.place,
                c.rule_type.as_str(),
                c.kind.as_str(),
                c.key.as_str(),
                c.flags,
                c.value_json.as_str(),
                c.id,
            )
        });
        // No file is in line order: one pass keeps the `limit` entries that follow the cursor.
        let mut best: Vec<Entry> = Vec::new();
        let keep = limit.max(1);
        for sect in Sect::ALL {
            let mut m = Merge::streaming(&v.segs, sect);
            while let Some(r) = self.st(&v, m.pull())? {
                if !v.live(&r, run) {
                    continue;
                }
                let e = entry(&v, r, false);
                if after.is_some_and(|a| order_key(&e) <= a) {
                    continue;
                }
                best.push(e);
                if best.len() >= keep.saturating_mul(2).max(1024) {
                    best.select_nth_unstable_by(keep - 1, |a, b| order_key(a).cmp(&order_key(b)));
                    best.truncate(keep);
                }
            }
        }
        best.sort_by(|a, b| order_key(a).cmp(&order_key(b)));
        best.truncate(limit);
        let next = match best.last() {
            Some(e) if best.len() >= limit => Some(OrderCursor {
                place: e.place,
                rule_type: e.rule_type.as_str().to_string(),
                kind: e.kind.as_str().to_string(),
                key: e.key.clone(),
                flags: i64::from(e.flags),
                value_json: e.value_json.clone(),
                id: e.id,
            }),
            _ => None,
        };
        Ok(Page { entries: best, next })
    }

    fn changed_page(
        &self,
        feed: &str,
        from: i64,
        to: i64,
        by_removed: bool,
        cursor: Option<&Cursor>,
        limit: usize,
    ) -> Result<Page<Cursor>> {
        let mut at = cursor
            .map(|c| changed_cursor(c).map_err(|_| foreign_cursor()))
            .transpose()?;
        let in_range = |run: Option<u64>| run.is_some_and(|r| signed(r) > from && signed(r) <= to);
        let mut entries = Vec::new();
        for v in self.reg.stores_of(feed) {
            if at.as_ref().is_some_and(|(dir, _, _)| v.dir < *dir) {
                continue;
            }
            // A store whose runs all lie outside the range changed nothing in it.
            if v.first_run == 0 || signed(v.first_run) > to || v.closed_run.is_some_and(|c| signed(c) <= from)
            {
                continue;
            }
            self.usable(&v, feed, from)?;
            // What existed at `from` and went at or below the floor may be gone from the files.
            if signed(v.first_run) <= from && from < signed(v.floor_run) {
                return Err(Error::Unavailable {
                    feed: feed.to_string(),
                    run: from,
                });
            }
            // An entry the range added and a later run below the floor closed may be gone too.
            if to < signed(v.floor_run) {
                return Err(Error::Unavailable {
                    feed: feed.to_string(),
                    run: to,
                });
            }
            // Only the segments from the first that names a run after `from` hold such records,
            // and the newer state of each is in a later one. A deletion closed everything.
            let closing = by_removed && in_range(v.closed_run);
            let first = if closing {
                0
            } else {
                v.segs
                    .iter()
                    .position(|s| {
                        let m = s.meta();
                        let newest = if by_removed {
                            m.max_removed_run
                        } else {
                            m.max_first_run
                        };
                        signed(newest) > from
                    })
                    .unwrap_or(v.segs.len())
            };
            let segs = v.segs.get(first..).unwrap_or_default();
            let (start_sect, mut pos) = match at.take() {
                Some((dir, sect, pos)) if dir == v.dir => (sect, pos),
                _ => (0, None),
            };
            for (i, sect) in Sect::ALL.iter().enumerate().skip(start_sect) {
                let mut m = Merge::streaming(segs, *sect);
                if let Some(p) = pos.take() {
                    self.st(&v, resume(&mut m, &p))?;
                }
                while let Some(r) = self.st(&v, m.pull())? {
                    let hit = if by_removed {
                        in_range(r.removed.map(|x| x.id).or(v.closed_run))
                    } else {
                        in_range(Some(r.first_run.id))
                    };
                    if !hit {
                        continue;
                    }
                    let here = Pos::of(&r);
                    entries.push(entry(&v, r, false));
                    if entries.len() >= limit {
                        let mut out = vec![CUR_CHANGED];
                        put_var(&mut out, v.dir);
                        put_var(&mut out, i as u64);
                        out.push(1);
                        here.put(&mut out);
                        return Ok(Page {
                            entries,
                            next: Some(Cursor(out)),
                        });
                    }
                }
            }
        }
        Ok(Page { entries, next: None })
    }

    fn added_by(
        &self,
        feed: &str,
        run: i64,
        sel: Added,
        with_raw: bool,
        f: &mut dyn FnMut(Entry) -> ControlFlow<()>,
    ) -> Result<()> {
        let Some(v) = self.view(feed, run)? else {
            return Ok(());
        };
        let Ok(run_id) = u64::try_from(run) else {
            return Ok(());
        };
        // The run's entries are in the segments from the first that names it on.
        let first = v
            .segs
            .iter()
            .position(|s| s.meta().max_first_run >= run_id)
            .unwrap_or(v.segs.len());
        let segs = v.segs.get(first..).unwrap_or_default();
        let records = segs.iter().fold(0u64, |n, s| n.saturating_add(s.meta().records));
        // A run that added few entries to a large file: by their ids, which the run reserved
        // as one range. Else one pass over the sections the selector's entries are in.
        if let Some((first_id, count)) = self.id_range(run)?
            && count.saturating_mul(BY_ID_COST) < records
        {
            for id in first_id..first_id.saturating_add(count) {
                let Some(r) = self.st(&v, view::by_id(segs, id))? else {
                    continue;
                };
                if r.first_run.id != run_id {
                    continue;
                }
                let e = entry(&v, r, with_raw);
                if sel.takes(&e) && f(e).is_break() {
                    return Ok(());
                }
            }
            return Ok(());
        }
        let sects: &[Sect] = match sel {
            Added::Any => &[Sect::Plain, Sect::Other, Sect::Addr],
            Added::Keys => &[Sect::Plain, Sect::Other],
            Added::Addresses => &[Sect::Addr],
            Added::Patterns => &[Sect::Other],
        };
        for sect in sects {
            let mut m = Merge::streaming(segs, *sect);
            while let Some(r) = self.st(&v, m.pull())? {
                if r.first_run.id != run_id {
                    continue;
                }
                let e = entry(&v, r, with_raw);
                if sel.takes(&e) && f(e).is_break() {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    fn identity_at(&self, (feed, run): FeedRun<'_>, ident: &Ident<'_>) -> Result<Option<RawLine>> {
        let Some(v) = self.view(feed, run)? else {
            return Ok(None);
        };
        let is = |r: &Rec| {
            r.rule_type.as_str() == ident.rule_type
                && r.kind.as_str() == ident.kind
                && r.key == ident.key
                && r.flags == ident.flags
                && r.value_json == ident.value_json
                && v.live(r, run)
        };
        let line = |r: Rec| (r.raw, r.line_no.map(signed));
        if ident.rule_type == RuleType::Browser.as_str() {
            // Browser rules have no key filter: a seek in their section.
            let mut m = Merge::new(&v.segs, Sect::Browser);
            self.st(&v, m.seek(ident.key.as_bytes()))?;
            while let Some(r) = self.st(&v, m.pull())? {
                if r.key != ident.key {
                    break;
                }
                if is(&r) {
                    return Ok(Some(line(r)));
                }
            }
            return Ok(None);
        }
        let mut recs = Vec::new();
        let res = {
            let mut seeks = self.seeks.borrow_mut();
            view::at_key_cached(&mut seeks, &v.segs, ident.key.as_bytes(), &mut recs)
        };
        self.st(&v, res)?;
        Ok(recs.into_iter().find(|r| is(r)).map(line))
    }

    fn raw_of(&self, (feed, run): FeedRun<'_>, id: i64) -> Result<Option<RawLine>> {
        let Ok(id) = u64::try_from(id) else {
            return Ok(None);
        };
        // Ids are never reused, so at most one store that had the feed id holds the entry.
        for v in self.reg.stores_of(feed).iter().rev() {
            self.usable(v, feed, run)?;
            if let Some(r) = self.st(v, view::by_id(&v.segs, id))? {
                return Ok(Some((r.raw, r.line_no.map(signed))));
            }
        }
        Ok(None)
    }
}

struct FeedWalk {
    view: Arc<FeedView>,
    run: i64,
    walk: Keyed,
    through: String,
}

impl FeedWalk {
    fn next_live_dns(
        &mut self,
        reg: &Registry,
        report_damage: bool,
        after: Option<&str>,
        hi: &str,
    ) -> Result<Option<String>> {
        loop {
            match self
                .walk
                .next_dns_live_bounded(&self.view, self.run, hi)
                .map_err(|e| fail_view(reg, report_damage, &self.view, e))?
            {
                KeyedLiveNext::End | KeyedLiveNext::AtOrPastHi(_) => return Ok(None),
                KeyedLiveNext::Dead(key) => {
                    self.through.clone_from(&key);
                }
                KeyedLiveNext::Live(key) => {
                    self.through.clone_from(&key);
                    if after.is_none_or(|a| key.as_str() > a) {
                        return Ok(Some(key));
                    }
                }
            }
        }
    }
}

fn open_feed_walk(
    reg: &Registry,
    report_damage: bool,
    cache: &mut SeekCache,
    view: &Arc<FeedView>,
    run: i64,
    (after, hi): (&str, &str),
) -> Result<(FeedWalk, Option<String>)> {
    let mut walk = Keyed::new(&view.segs, RuleType::Dns);
    for m in &mut walk.merges {
        m.seek_cached(cache, after.as_bytes())
            .map_err(|e| fail_view(reg, report_damage, view, e))?;
    }
    let mut fw = FeedWalk {
        view: view.clone(),
        run,
        walk,
        through: after.to_owned(),
    };
    let first = fw.next_live_dns(reg, report_damage, Some(after), hi)?;
    Ok((fw, first))
}

/// Decoded block bytes the waiting walks of one subtree read keep ([`keys_between_heap`], a
/// reader's [`RangeHeap`]). Within it a walk waits in the heap as it stands, so reads over a
/// bundle of ordinary size decode nothing twice; past it, a waiting walk is parked
/// ([`Keyed::park`]) and reads its block again (through the shared block cache) when advanced.
/// Without the bound, one read over hundreds of feeds pins a block per segment cursor of each,
/// outside that cache (#64).
const RESIDENT_BLOCK_BYTES: usize = 4 << 20;

/// Which walks of a subtree read keep their blocks: those admitted within the budget, and the
/// one other walk advanced last.
struct Resident {
    budget: usize,
    held: usize,
    /// The kept walks and the block bytes each was last charged.
    kept: HashMap<usize, usize>,
    active: Option<usize>,
}

impl Resident {
    fn new(budget: usize) -> Resident {
        Resident {
            budget,
            held: 0,
            kept: HashMap::new(),
            active: None,
        }
    }

    /// Admits walk `idx`, holding `bytes`, when it fits the budget; false: park it.
    fn admit(&mut self, idx: usize, bytes: usize) -> bool {
        let fits = self.held.saturating_add(bytes) <= self.budget;
        if fits {
            self.held += bytes;
            self.kept.insert(idx, bytes);
        }
        fits
    }

    /// Walk `idx` is advanced: the parked walk that was active before it, if another, to park.
    fn activate(&mut self, idx: usize) -> Option<usize> {
        if self.kept.contains_key(&idx) {
            return None;
        }
        self.active.replace(idx).filter(|&prev| prev != idx)
    }

    /// Walk `idx` was advanced and now holds `bytes`: a kept walk is charged what it holds now.
    /// False when that no longer fits: the walk is no longer kept, and is to be parked (a
    /// walk that moved into larger blocks would otherwise hold more than the budget says).
    fn recharge(&mut self, idx: usize, bytes: usize) -> bool {
        let Some(charged) = self.kept.get_mut(&idx) else {
            return true;
        };
        let held = self.held.saturating_sub(*charged).saturating_add(bytes);
        if held <= self.budget {
            self.held = held;
            *charged = bytes;
            return true;
        }
        self.held = self.held.saturating_sub(*charged);
        self.kept.remove(&idx);
        false
    }

    /// The read is over: the parked walk that was active, to park.
    fn idle(&mut self) -> Option<usize> {
        self.active.take()
    }
}

/// Globally limited min-heap merge for `keys_between` over `resolved` `(view, run)` pairs.
fn keys_between_heap(
    reg: &Registry,
    report_damage: bool,
    cache: &mut SeekCache,
    resolved: &[(Arc<FeedView>, i64)],
    after: &str,
    hi: &str,
    limit: usize,
) -> Result<Vec<String>> {
    let mut walks: Vec<FeedWalk> = Vec::with_capacity(resolved.len());
    let mut heap: BinaryHeap<Reverse<(String, usize)>> = BinaryHeap::new();

    // The walks keep their decoded blocks up to RESIDENT_BLOCK_BYTES; the walks past it are
    // parked while they wait in the heap (#64).
    let mut resident = Resident::new(RESIDENT_BLOCK_BYTES);
    for (v, run) in resolved {
        let (mut fw, first_key) = open_feed_walk(reg, report_damage, cache, v, *run, (after, hi))?;
        let idx = walks.len();
        if !resident.admit(idx, fw.walk.block_bytes()) {
            fw.walk.park();
        }
        walks.push(fw);
        if let Some(k) = first_key {
            heap.push(Reverse((k, idx)));
        }
    }

    let mut out = Vec::new();
    while out.len() < limit {
        let Some(Reverse((key, _))) = heap.peek() else {
            break;
        };
        let key = key.clone();
        out.push(key.clone());
        let need_more = out.len() < limit;
        while heap.peek().is_some_and(|Reverse((k, _))| k == &key) {
            let Some(Reverse((_, idx))) = heap.pop() else {
                break;
            };
            if !need_more {
                continue;
            }
            if let Some(prev) = resident.activate(idx) {
                walks[prev].walk.park();
            }
            if let Some(next_key) = walks[idx].next_live_dns(reg, report_damage, None, hi)? {
                heap.push(Reverse((next_key, idx)));
            }
            if !resident.recharge(idx, walks[idx].walk.block_bytes()) {
                walks[idx].walk.park();
            }
        }
    }

    // Save cursors back only after the whole call succeeds.
    for fw in walks {
        for m in fw.walk.merges {
            m.save(cache, fw.through.as_bytes());
        }
    }
    Ok(out)
}

// --- OrderedEntries ------------------------------------------------------------------------------

struct ResolvedFeed {
    view: Arc<FeedView>,
    /// Weak filter cache slots matching `view.segs` (oldest first); pins zero bytes outside Gate.
    filters: Vec<Option<Weak<Filter>>>,
    /// `Registry::damage_mark_count(view.dir)` recorded at reader `open`.
    damage_marks_at_open: u64,
}

struct FeedSlot {
    feed: String,
    run: i64,
    resolved: Option<usize>,
}

/// Heap entry state for a stream in [`RangeHeap`].
///
/// Ordering (`Deferred < Peeked < Live`) ensures that for equal keys, deferred or unverified
/// streams are resolved before any verified `Live` entry at that key is emitted.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum HeapTag {
    /// Emitted as the final key of a `limit`-capped page; advancement deferred to the next query.
    Deferred = 0,
    /// Un-pulled lower bound sitting at `keyed.peek()` (stopped at `>= prev_hi` without scanning).
    Peeked = 1,
    /// Pulled from `keyed` and verified to have a live DNS record at this key.
    Live = 2,
}

struct RangeStream {
    view: Arc<FeedView>,
    run: i64,
    keyed: Keyed,
    sought_to: Option<String>,
    ended: bool,
}

impl RangeStream {
    fn new(view: Arc<FeedView>, run: i64) -> RangeStream {
        let keyed = Keyed::new(&view.segs, RuleType::Dns);
        RangeStream {
            view,
            run,
            keyed,
            sought_to: None,
            ended: false,
        }
    }

    /// Positions the stream at `after` and peeks its first candidate key without scanning records.
    fn init_at(&mut self, after: &str) -> store::Result<Option<(String, HeapTag)>> {
        self.keyed.seek(after.as_bytes())?;
        self.sought_to = Some(after.to_owned());
        match self.keyed.peek_key()? {
            Some(k) => Ok(Some((k, HeapTag::Peeked))),
            None => {
                self.ended = true;
                Ok(None)
            }
        }
    }

    /// Advances to the next live DNS key strictly in `(after, hi)`, stopping at the first peeked
    /// key `>= hi` so queries never scan closed records past `hi` and never retain per-key history.
    fn advance_bounded(&mut self, after: Option<&str>, hi: &str) -> store::Result<Option<(String, HeapTag)>> {
        if self.ended {
            return Ok(None);
        }
        if let Some(a) = after
            && self.sought_to.as_deref() < Some(a)
        {
            if self.keyed.peek_key()?.is_some_and(|pk| pk.as_str() <= a) {
                self.keyed.seek(a.as_bytes())?;
            }
            self.sought_to = Some(a.to_owned());
        }
        loop {
            match self.keyed.next_dns_live_bounded(&self.view, self.run, hi)? {
                KeyedLiveNext::End => {
                    self.ended = true;
                    return Ok(None);
                }
                KeyedLiveNext::AtOrPastHi(k) => return Ok(Some((k, HeapTag::Peeked))),
                KeyedLiveNext::Dead(key) => {
                    if self.sought_to.as_deref() < Some(key.as_str()) {
                        self.sought_to = Some(key);
                    }
                }
                KeyedLiveNext::Live(key) => {
                    if self.sought_to.as_deref() < Some(key.as_str()) {
                        self.sought_to = Some(key.clone());
                    }
                    if after.is_none_or(|a| key.as_str() > a) {
                        return Ok(Some((key, HeapTag::Live)));
                    }
                }
            }
        }
    }
}

/// Persistent lazy k-way min-heap for ascending `keys_between` subtree probes.
struct RangeHeap {
    mask: Vec<bool>,
    streams: Vec<RangeStream>,
    heap: BinaryHeap<Reverse<(String, HeapTag, usize)>>,
    /// Every stream holds a lower bound strictly past `high_water` (or `Deferred` at `high_water`).
    high_water: String,
    initialized: bool,
    /// The streams that keep their decoded blocks while they wait ([`RESIDENT_BLOCK_BYTES`]).
    resident: Resident,
}

impl RangeHeap {
    fn new(slots: &[FeedSlot], views: &[ResolvedFeed], mask: Vec<bool>, resident_bytes: usize) -> RangeHeap {
        let mut streams = Vec::new();
        let mut seen: HashMap<(usize, i64), ()> = HashMap::new();
        for (i, slot) in slots.iter().enumerate() {
            if !mask.get(i).copied().unwrap_or(false) {
                continue;
            }
            let Some(vidx) = slot.resolved else {
                continue;
            };
            let view = views[vidx].view.clone();
            if seen.insert((Arc::as_ptr(&view) as usize, slot.run), ()).is_some() {
                continue;
            }
            streams.push(RangeStream::new(view, slot.run));
        }
        RangeHeap {
            mask,
            streams,
            heap: BinaryHeap::new(),
            high_water: String::new(),
            initialized: false,
            resident: Resident::new(resident_bytes),
        }
    }

    /// Seeks every stream to `after` for its first key. The streams past the reader's
    /// [`RESIDENT_BLOCK_BYTES`] are parked while they wait in the heap: the heap lives as long
    /// as the reader, and one over a bundle of hundreds of feeds would otherwise pin a decoded
    /// block per segment cursor of every feed, outside the shared block cache (#64). Such a
    /// stream reads its block again when advanced, keeps it while it is the one advanced, and
    /// is parked again once another is or the query returns.
    fn initialize(&mut self, reg: &Registry, report_damage: bool, after: &str) -> Result<()> {
        for (idx, s) in self.streams.iter_mut().enumerate() {
            let first = s.init_at(after);
            if !self.resident.admit(idx, s.keyed.block_bytes()) {
                s.keyed.park();
            }
            if let Some((k, tag)) = first.map_err(|e| fail_view(reg, report_damage, &s.view, e))? {
                self.heap.push(Reverse((k, tag, idx)));
            }
        }
        self.high_water = after.to_owned();
        self.initialized = true;
        Ok(())
    }

    fn advance_stream(
        &mut self,
        reg: &Registry,
        report_damage: bool,
        idx: usize,
        after: Option<&str>,
        hi: &str,
    ) -> Result<()> {
        if let Some(prev) = self.resident.activate(idx) {
            self.streams[prev].keyed.park();
        }
        let s = &mut self.streams[idx];
        if let Some((k, tag)) = s
            .advance_bounded(after, hi)
            .map_err(|e| fail_view(reg, report_damage, &s.view, e))?
        {
            self.heap.push(Reverse((k, tag, idx)));
        }
        if !self.resident.recharge(idx, s.keyed.block_bytes()) {
            s.keyed.park();
        }
        Ok(())
    }

    fn advance_emitted_key(
        &mut self,
        reg: &Registry,
        report_damage: bool,
        key: &str,
        hi: &str,
        defer: bool,
    ) -> Result<()> {
        let mut popped = Vec::new();
        while self
            .heap
            .peek()
            .is_some_and(|Reverse((k, t, _))| *t == HeapTag::Live && k.as_str() == key)
        {
            if let Some(Reverse((_, _, idx))) = self.heap.pop() {
                popped.push(idx);
            }
        }
        for idx in popped {
            if defer {
                self.heap.push(Reverse((key.to_owned(), HeapTag::Deferred, idx)));
            } else {
                self.advance_stream(reg, report_damage, idx, None, hi)?;
            }
        }
        Ok(())
    }

    fn query(
        &mut self,
        reg: &Registry,
        report_damage: bool,
        after: &str,
        hi: &str,
        limit: usize,
    ) -> Result<Vec<String>> {
        if !self.initialized {
            self.initialize(reg, report_damage, after)?;
        }

        let mut out = Vec::new();
        while out.len() < limit {
            let Some(Reverse((top_key, tag, _))) = self.heap.peek() else {
                break;
            };
            if top_key.as_str() >= hi {
                break;
            }
            if top_key.as_str() <= after {
                if self.high_water.as_str() < after {
                    self.high_water = after.to_owned();
                }
                let Some(Reverse((_, _, idx))) = self.heap.pop() else {
                    break;
                };
                self.advance_stream(reg, report_damage, idx, Some(after), hi)?;
                continue;
            }
            if *tag != HeapTag::Live {
                let Some(Reverse((_, _, idx))) = self.heap.pop() else {
                    break;
                };
                self.advance_stream(reg, report_damage, idx, None, hi)?;
                continue;
            }
            let key = top_key.clone();
            self.high_water.clone_from(&key);
            out.push(key.clone());
            self.advance_emitted_key(reg, report_damage, &key, hi, out.len() >= limit)?;
        }
        if let Some(prev) = self.resident.idle() {
            self.streams[prev].keyed.park();
        }
        Ok(out)
    }
}

/// Persistent `Send + 'static` reader for ordered point (`at_key`) and subtree (`keys_between`)
/// reads over a fixed snapshot of feeds.
///
/// Deduplicates resolved views by `(dir, Arc::as_ptr)`, caches `Weak<Filter>` handles so hot
/// lookups stay lock-free without pinning filters outside `Gate::FILTER_CAP`, maintains an O(1)
/// CLOCK `SeekCache`, and uses a lazy `RangeHeap` for O(1) empty-subtree probes with
/// non-destructive fallbacks for hyphenated-sibling and numeric IPv4-literal prefixes.
pub struct OrderedEntries {
    reg: Arc<Registry>,
    report_damage: bool,
    slots: Vec<FeedSlot>,
    views: Vec<ResolvedFeed>,
    unique_views: bool,
    checked_damage_gen: u64,
    seeks: SeekCache,
    range: Option<RangeHeap>,
    /// Lazily populated compact reversed IPv4 literal indices per `(Arc::as_ptr(view), run)`.
    /// Bounded in total entry count by `numeric_addr_cap`; stays empty unless a 1..=3-octet
    /// numeric subtree query with an active `ip_mask` is issued.
    numeric_addr: HashMap<(usize, i64), NumericAddrEntry>,
    numeric_addr_count: usize,
    numeric_addr_cap: usize,
    /// The range heap's [`RESIDENT_BLOCK_BYTES`] (tests lower it).
    resident_block_bytes: usize,
    ts: TsCache,
    scratch_recs: Vec<Rec>,
}

impl OrderedEntries {
    pub fn open(reg: Arc<Registry>, feeds: &[FeedRun<'_>], report_damage: bool) -> Result<OrderedEntries> {
        let mut views: Vec<ResolvedFeed> = Vec::new();
        let mut by_view: HashMap<(u64, *const FeedView), usize> = HashMap::new();
        let mut by_pair: HashMap<(&str, i64), Option<usize>> = HashMap::new();
        let mut slots: Vec<FeedSlot> = Vec::with_capacity(feeds.len());
        let mut unique_views = true;
        let checked_damage_gen = reg.damage_gen();

        for &(feed, run) in feeds {
            let resolved = if let Some(&cached) = by_pair.get(&(feed, run)) {
                if cached.is_some() {
                    unique_views = false;
                }
                cached
            } else {
                let res = match resolve_view_with_marks(&reg, feed, run)? {
                    Some((v, damage_marks_at_open)) => {
                        let key = (v.dir, Arc::as_ptr(&v));
                        let idx = match by_view.get(&key) {
                            Some(&existing) => {
                                unique_views = false;
                                existing
                            }
                            None => {
                                let idx = views.len();
                                let filters = vec![None; v.segs.len()];
                                views.push(ResolvedFeed {
                                    view: v,
                                    filters,
                                    damage_marks_at_open,
                                });
                                by_view.insert(key, idx);
                                idx
                            }
                        };
                        Some(idx)
                    }
                    None => None,
                };
                by_pair.insert((feed, run), res);
                res
            };
            slots.push(FeedSlot {
                feed: feed.to_string(),
                run,
                resolved,
            });
        }

        Ok(OrderedEntries {
            reg,
            report_damage,
            slots,
            views,
            unique_views,
            checked_damage_gen,
            seeks: SeekCache::default(),
            range: None,
            numeric_addr: HashMap::new(),
            numeric_addr_count: 0,
            numeric_addr_cap: DEFAULT_NUMERIC_ADDR_CAP,
            resident_block_bytes: RESIDENT_BLOCK_BYTES,
            ts: TsCache::default(),
            scratch_recs: Vec::new(),
        })
    }

    /// Re-verifies that no feed store held by this reader was marked damaged since `open`
    /// (including a damage mark that was subsequently cleared by a rebuild).
    /// O(1) lock-free atomic check when the registry's damage generation has not changed.
    pub fn check_health(&mut self) -> Result<()> {
        let damage_gen = self.reg.damage_gen();
        if damage_gen == self.checked_damage_gen {
            return Ok(());
        }
        for slot in &self.slots {
            if let Some(idx) = slot.resolved {
                let rf = &self.views[idx];
                check_usable_since(&self.reg, &rf.view, &slot.feed, slot.run, rf.damage_marks_at_open)?;
            }
        }
        self.checked_damage_gen = damage_gen;
        Ok(())
    }

    /// Seek-cache hits observed by this reader instance.
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn seek_hits(&self) -> u64 {
        self.seeks.hits()
    }

    /// Seek-cache misses observed by this reader instance.
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn seek_misses(&self) -> u64 {
        self.seeks.misses()
    }

    /// Point lookup at `key` across the snapshot feeds, yielding `(slot_index, Entry)` to `f`.
    pub fn at_key(
        &mut self,
        key: &str,
        with_raw: bool,
        f: &mut dyn FnMut(usize, Entry) -> ControlFlow<()>,
    ) -> Result<()> {
        self.check_health()?;
        let kb = key.as_bytes();
        let hash = filter::key_hash(kb);
        let addr = view::key_address(kb).map(|first| (first, filter::key_hash(&first)));

        if self.unique_views {
            for (slot_idx, slot) in self.slots.iter().enumerate() {
                let Some(vidx) = slot.resolved else {
                    continue;
                };
                self.scratch_recs.clear();
                let rf = &mut self.views[vidx];
                view::at_key_hashed(
                    &mut self.seeks,
                    &rf.view.segs,
                    kb,
                    hash,
                    addr,
                    Some(&mut rf.filters),
                    &mut self.scratch_recs,
                )
                .map_err(|e| fail_view(&self.reg, self.report_damage, &rf.view, e))?;
                for r in &self.scratch_recs {
                    if rf.view.live(r, slot.run)
                        && f(slot_idx, entry_ref(&rf.view, r, with_raw, &mut self.ts)).is_break()
                    {
                        return Ok(());
                    }
                }
            }
            return Ok(());
        }

        let mut cached: Vec<Option<Vec<Rec>>> = vec![None; self.views.len()];
        for (slot_idx, slot) in self.slots.iter().enumerate() {
            let Some(vidx) = slot.resolved else {
                continue;
            };
            if cached[vidx].is_none() {
                let mut recs = Vec::new();
                let rf = &mut self.views[vidx];
                view::at_key_hashed(
                    &mut self.seeks,
                    &rf.view.segs,
                    kb,
                    hash,
                    addr,
                    Some(&mut rf.filters),
                    &mut recs,
                )
                .map_err(|e| fail_view(&self.reg, self.report_damage, &rf.view, e))?;
                cached[vidx] = Some(recs);
            }
            let view = &self.views[vidx].view;
            if let Some(recs) = cached[vidx].as_deref() {
                for r in recs {
                    if view.live(r, slot.run)
                        && f(slot_idx, entry_ref(view, r, with_raw, &mut self.ts)).is_break()
                    {
                        return Ok(());
                    }
                }
            }
        }
        Ok(())
    }

    /// Distinct `dns` keys strictly in `(after, hi)` across all feeds in this reader, ascending,
    /// at most `limit` (matches [`EntrySource::keys_between`]).
    pub fn keys_between(&mut self, after: &str, hi: &str, limit: usize) -> Result<Vec<String>> {
        self.keys_between_masked(None, None, after, hi, limit)
    }

    /// Like [`Self::keys_between`], restricting `Plain`/`Other` DNS scans to slots where
    /// `dns_mask[slot]` is true. When `ip_mask` is `Some(m)` and `hi` is a 1..=3-octet canonical
    /// numeric IPv4 prefix (`"<prefix>/"`), also discovers reversed IPv4 literal keys from
    /// `Sect::Addr` in slots where `m[slot]` is true. When `ip_mask` is `None`, only `dns` keys
    /// are scanned.
    pub fn keys_between_filtered(
        &mut self,
        dns_mask: &[bool],
        ip_mask: Option<&[bool]>,
        after: &str,
        hi: &str,
        limit: usize,
    ) -> Result<Vec<String>> {
        self.keys_between_masked(Some(dns_mask), ip_mask, after, hi, limit)
    }

    fn resolved_for_mask(&self, mask: Option<&[bool]>) -> Vec<(Arc<FeedView>, i64)> {
        let mut out = Vec::new();
        let mut seen: HashMap<(usize, i64), ()> = HashMap::new();
        for (i, slot) in self.slots.iter().enumerate() {
            if let Some(m) = mask
                && !m.get(i).copied().unwrap_or(false)
            {
                continue;
            }
            let Some(vidx) = slot.resolved else {
                continue;
            };
            let v = &self.views[vidx].view;
            if seen.insert((Arc::as_ptr(v) as usize, slot.run), ()).is_none() {
                out.push((v.clone(), slot.run));
            }
        }
        out
    }

    fn mask_matches(&self, rh_mask: &[bool], dns_mask: Option<&[bool]>) -> bool {
        match dns_mask {
            Some(m) => rh_mask == m,
            None => rh_mask.len() == self.slots.len() && rh_mask.iter().all(|&b| b),
        }
    }

    fn collect_cached_numeric_codes(
        codes: &[u32],
        after: &str,
        hi: &str,
        limit: usize,
        top_codes: &mut BTreeSet<u32>,
        stack: &mut [u8; 16],
    ) {
        let start = codes.partition_point(|&code| format_rev_ipv4_stack(code, stack) <= after);
        for &code in &codes[start..] {
            if format_rev_ipv4_stack(code, stack) >= hi {
                break;
            }
            if top_codes.len() == limit && top_codes.last().is_some_and(|&max| code >= max) {
                break;
            }
            if top_codes.insert(code) && top_codes.len() > limit {
                top_codes.pop_last();
            }
        }
    }

    /// True when a subtree query with upper bound `hi` and `ip_mask` needs the reversed-IPv4
    /// literal index built over the enabled IP feeds.
    pub fn needs_numeric_index(hi: &str, ip_mask: &[bool]) -> bool {
        is_numeric_subtree_hi(hi) && ip_mask.iter().any(|&b| b)
    }

    fn take_or_start_numeric_builder(
        &mut self,
        v: &Arc<FeedView>,
        run: i64,
    ) -> Result<Option<Box<NumericBuilder>>> {
        let cache_key = (Arc::as_ptr(v) as usize, run);
        if matches!(
            self.numeric_addr.get(&cache_key),
            Some(NumericAddrEntry::Cached(_) | NumericAddrEntry::Spilled(_))
        ) {
            return Ok(None);
        }
        if v.segs.iter().all(|s| s.meta().by_sect[Sect::Addr.index()] == 0) {
            self.numeric_addr
                .insert(cache_key, NumericAddrEntry::Cached(Box::default()));
            return Ok(None);
        }
        let in_flight: usize = self
            .numeric_addr
            .iter()
            .filter(|&(&k, _)| k != cache_key)
            .map(|(_, e)| match e {
                NumericAddrEntry::Building(b) => b.reserved_cap(),
                _ => 0,
            })
            .sum();
        let remaining = self
            .numeric_addr_cap
            .saturating_sub(self.numeric_addr_count.saturating_add(in_flight));
        let mut builder = match self.numeric_addr.remove(&cache_key) {
            Some(NumericAddrEntry::Building(b)) => b,
            _ => Box::new(NumericBuilder::start(
                &self.reg,
                self.report_damage,
                v.clone(),
                run,
                remaining,
            )?),
        };
        builder.in_mem_cap = builder.in_mem_cap.min(remaining);
        Ok(Some(builder))
    }

    fn finish_numeric_entry(&mut self, cache_key: (usize, i64), entry: NumericAddrEntry) {
        if let NumericAddrEntry::Cached(codes) = &entry {
            self.numeric_addr_count = self.numeric_addr_count.saturating_add(codes.len());
        }
        self.numeric_addr.insert(cache_key, entry);
    }

    /// Advances construction of the reversed-IPv4 literal index for feeds enabled in `ip_mask` by
    /// at most `budget` segment/sort records. Returns `Ok(true)` once every feed in `ip_mask` is
    /// ready (`Cached` in RAM or `Spilled` to a flat staging file), or `Ok(false)` when callers
    /// should yield back to the scheduler and resume on the next step.
    pub fn prepare_numeric_step(&mut self, ip_mask: &[bool], budget: usize) -> Result<bool> {
        self.check_health()?;
        let mut left = budget.max(1);
        for (v, run) in self.resolved_for_mask(Some(ip_mask)) {
            let Some(mut builder) = self.take_or_start_numeric_builder(&v, run)? else {
                continue;
            };
            let cache_key = (Arc::as_ptr(&v) as usize, run);
            let (spent, finished) = builder.step(&self.reg, self.report_damage, left)?;
            let Some(entry) = finished else {
                self.numeric_addr
                    .insert(cache_key, NumericAddrEntry::Building(builder));
                return Ok(false);
            };
            self.finish_numeric_entry(cache_key, entry);
            left = left.saturating_sub(spent.max(1));
            if left == 0 {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn ensure_numeric_ready(&mut self, v: &Arc<FeedView>, run: i64) -> Result<()> {
        let Some(mut builder) = self.take_or_start_numeric_builder(v, run)? else {
            return Ok(());
        };
        let cache_key = (Arc::as_ptr(v) as usize, run);
        loop {
            let (_, finished) = builder.step(&self.reg, self.report_damage, usize::MAX)?;
            if let Some(entry) = finished {
                self.finish_numeric_entry(cache_key, entry);
                return Ok(());
            }
        }
    }

    fn query_numeric_feed(
        &mut self,
        v: &Arc<FeedView>,
        run: i64,
        (after, hi, limit): (&str, &str, usize),
        top_codes: &mut BTreeSet<u32>,
        stack: &mut [u8; 16],
    ) -> Result<()> {
        self.ensure_numeric_ready(v, run)?;
        let cache_key = (Arc::as_ptr(v) as usize, run);
        match self.numeric_addr.get(&cache_key) {
            Some(NumericAddrEntry::Cached(codes)) => {
                Self::collect_cached_numeric_codes(codes, after, hi, limit, top_codes, stack);
            }
            Some(NumericAddrEntry::Spilled(spilled)) => {
                spilled
                    .collect_range((after, hi, limit), top_codes, stack)
                    .map_err(|e| staging_err(v, e))?;
            }
            Some(NumericAddrEntry::Building(_)) | None => {}
        }
        Ok(())
    }

    fn keys_between_numeric_subtree(
        &mut self,
        dns_mask: Option<&[bool]>,
        ip_mask: &[bool],
        after: &str,
        hi: &str,
        limit: usize,
    ) -> Result<Vec<String>> {
        let dns_resolved = self.resolved_for_mask(dns_mask);
        let mut out = keys_between_heap(
            &self.reg,
            self.report_damage,
            &mut self.seeks,
            &dns_resolved,
            after,
            hi,
            limit,
        )?;
        let ip_resolved = self.resolved_for_mask(Some(ip_mask));
        let mut top_codes: BTreeSet<u32> = BTreeSet::new();
        let mut stack = [0u8; 16];
        for (v, run) in &ip_resolved {
            self.query_numeric_feed(v, *run, (after, hi, limit), &mut top_codes, &mut stack)?;
        }
        if !top_codes.is_empty() {
            for code in top_codes {
                out.push(format_rev_ipv4_stack(code, &mut stack).to_owned());
            }
            out.sort();
            out.dedup();
            out.truncate(limit);
        }
        Ok(out)
    }

    fn keys_between_masked(
        &mut self,
        dns_mask: Option<&[bool]>,
        ip_mask: Option<&[bool]>,
        after: &str,
        hi: &str,
        limit: usize,
    ) -> Result<Vec<String>> {
        self.check_health()?;
        if limit == 0 || after >= hi {
            return Ok(Vec::new());
        }

        // Numeric subtree prefixes (e.g. `4.3/` covering reversed IPv4 literal `4.3.2.1`) with an
        // active `ip_mask` use a non-destructive fallback so `RangeHeap::high_water` never
        // advances past a truncated `limit`.
        if let Some(ip_m) = ip_mask
            && is_numeric_subtree_hi(hi)
            && ip_m.iter().any(|&b| b)
        {
            return self.keys_between_numeric_subtree(dns_mask, ip_m, after, hi, limit);
        }

        // If the persistent heap exists for a different mask or is already past `after` (e.g. a
        // hyphenated sibling `com.ads-click.` queried after `com.ads.`), answer non-destructively.
        let use_heap = match &self.range {
            None => true,
            Some(rh) => {
                self.mask_matches(&rh.mask, dns_mask) && (!rh.initialized || after >= rh.high_water.as_str())
            }
        };
        if !use_heap {
            let dns_resolved = self.resolved_for_mask(dns_mask);
            return keys_between_heap(
                &self.reg,
                self.report_damage,
                &mut self.seeks,
                &dns_resolved,
                after,
                hi,
                limit,
            );
        }

        // Take ownership of the heap before mutating so any mid-call error drops it cleanly.
        let mut rh = match self.range.take() {
            Some(rh) => rh,
            None => {
                let dns_bits: Vec<bool> = match dns_mask {
                    Some(m) => m.to_vec(),
                    None => vec![true; self.slots.len()],
                };
                RangeHeap::new(&self.slots, &self.views, dns_bits, self.resident_block_bytes)
            }
        };
        let keys = rh.query(&self.reg, self.report_damage, after, hi, limit)?;
        self.range = Some(rh);
        Ok(keys)
    }

    #[cfg(test)]
    pub(crate) fn set_numeric_addr_cap(&mut self, cap: usize) {
        self.numeric_addr_cap = cap;
    }

    #[cfg(test)]
    pub(crate) fn set_resident_block_bytes(&mut self, bytes: usize) {
        self.resident_block_bytes = bytes;
        self.range = None;
    }

    #[cfg(test)]
    pub(crate) fn live_weak_filters(&self) -> usize {
        self.views
            .iter()
            .flat_map(|rf| rf.filters.iter())
            .filter(|w| w.as_ref().and_then(Weak::upgrade).is_some())
            .count()
    }
}

// --- OrderStream ---------------------------------------------------------------------------------

/// Result of one bounded [`OrderStream::step`].
pub enum OrderStep {
    /// Still scanning the feed's segments into the external sorter.
    Scanning,
    /// Draining sorted entries in exact [`EntrySource::order_page`] order.
    Rows { entries: Vec<Entry>, done: bool },
}

enum OrderState {
    Scanning {
        sect: usize,
        merge: Option<Merge>,
        sorter: Option<Sorter>,
    },
    Merging(Box<SorterMerge>),
    Draining {
        sorted: Sorted,
    },
    Done,
    Failed,
}

/// Fixed header length of an [`OrderStream`] sort record:
/// `place(8) + rule_type(1) + kind(1) + flags(2) + id(8) + key_len(4) + val_len(4)`.
const ORDER_REC_HEAD: usize = 28;

fn encode_order_rec(v: &FeedView, r: &Rec, out: &mut Vec<u8>) -> store::Result<()> {
    out.clear();
    let key_b = r.key.as_bytes();
    let val_b = r.value_json.as_bytes();
    let key_len = u32::try_from(key_b.len()).or_else(|_| store::misuse("order key too large"))?;
    let val_len = u32::try_from(val_b.len()).or_else(|_| store::misuse("order value too large"))?;
    out.extend_from_slice(&r.place().to_le_bytes());
    out.push(type_code(r.rule_type));
    out.push(kind_code(r.kind));
    out.extend_from_slice(&r.flags.to_le_bytes());
    out.extend_from_slice(&signed(r.id).to_le_bytes());
    out.extend_from_slice(&key_len.to_le_bytes());
    out.extend_from_slice(&val_len.to_le_bytes());
    out.extend_from_slice(key_b);
    out.extend_from_slice(val_b);
    match r.line_no.map(signed) {
        Some(line) => {
            out.push(1);
            out.extend_from_slice(&line.to_le_bytes());
        }
        None => out.push(0),
    }
    out.extend_from_slice(&r.first_seen_us().to_le_bytes());
    out.extend_from_slice(&signed(r.first_run.id).to_le_bytes());
    match r.removed.map(|x| x.id).or(v.closed_run).map(signed) {
        Some(rem) => {
            out.push(1);
            out.extend_from_slice(&rem.to_le_bytes());
        }
        None => out.push(0),
    }
    match r.addr {
        Some((first, last)) => {
            out.push(1);
            out.extend_from_slice(&first);
            out.extend_from_slice(&last);
        }
        None => out.push(0),
    }
    Ok(())
}

#[expect(
    clippy::type_complexity,
    reason = "matches the 7-tuple order_key layout verbatim"
)]
fn parse_order_key(buf: &[u8]) -> Option<(i64, &'static str, &'static str, &[u8], u16, &[u8], i64)> {
    if buf.len() < ORDER_REC_HEAD {
        return None;
    }
    let place = i64::from_le_bytes(buf[0..8].try_into().ok()?);
    let rt = type_of(buf[8])?.as_str();
    let kind = kind_of(buf[9])?.as_str();
    let flags = u16::from_le_bytes(buf[10..12].try_into().ok()?);
    let id = i64::from_le_bytes(buf[12..20].try_into().ok()?);
    let key_len = usize::try_from(u32::from_le_bytes(buf[20..24].try_into().ok()?)).ok()?;
    let val_len = usize::try_from(u32::from_le_bytes(buf[24..28].try_into().ok()?)).ok()?;
    let key_end = ORDER_REC_HEAD.checked_add(key_len)?;
    let val_end = key_end.checked_add(val_len)?;
    let key = buf.get(ORDER_REC_HEAD..key_end)?;
    let val = buf.get(key_end..val_end)?;
    Some((place, rt, kind, key, flags, val, id))
}

/// Exact 7-tuple [`order_key`] comparator on records produced by [`encode_order_rec`].
fn order_rec_cmp(a: &[u8], b: &[u8]) -> Ordering {
    match (parse_order_key(a), parse_order_key(b)) {
        (Some(x), Some(y)) => x.cmp(&y),
        _ => a.cmp(b),
    }
}

fn decode_order_rec(buf: &[u8], v: &FeedView, ts: &mut TsCache) -> store::Result<Entry> {
    let mut r = Reader::new(buf);
    let place = r.i64_le()?;
    let rule_type = type_of(r.u8()?).ok_or_else(|| StoreError::Corrupt("order record rule type".into()))?;
    let kind = kind_of(r.u8()?).ok_or_else(|| StoreError::Corrupt("order record kind".into()))?;
    let flags = u16::from_le_bytes(r.array()?);
    let id = r.i64_le()?;
    let key_len = usize::try_from(r.u32_le()?).or_else(|_| store::corrupt("order key length"))?;
    let val_len = usize::try_from(r.u32_le()?).or_else(|_| store::corrupt("order value length"))?;
    let key = std::str::from_utf8(r.bytes(key_len)?)
        .or_else(|_| store::corrupt("order record key utf-8"))?
        .to_owned();
    let value_json = std::str::from_utf8(r.bytes(val_len)?)
        .or_else(|_| store::corrupt("order record value utf-8"))?
        .to_owned();
    let line_no = match r.u8()? {
        0 => None,
        1 => Some(r.i64_le()?),
        _ => return store::corrupt("order record line flag"),
    };
    let first_seen_us = r.i64_le()?;
    let first_run = r.i64_le()?;
    let removed_run = match r.u8()? {
        0 => None,
        1 => Some(r.i64_le()?),
        _ => return store::corrupt("order record removed flag"),
    };
    let ip = match r.u8()? {
        0 => None,
        1 => Some((r.array::<16>()?, r.array::<16>()?)),
        _ => return store::corrupt("order record ip flag"),
    };
    if !r.is_empty() {
        return store::corrupt("order record has trailing bytes");
    }
    Ok(Entry {
        id,
        feed: v.origin_id.clone(),
        rule_type,
        kind,
        key,
        flags,
        value_json,
        line_no,
        place,
        first_seen_at: ts.format(first_seen_us),
        first_run,
        removed_run,
        ip,
        raw: None,
    })
}

/// Single-pass bounded-RAM stream yielding every live entry of one feed in exact
/// [`EntrySource::order_page`] order without quadratic full-feed rescans.
///
/// Segment read failures route through [`fail_view`] (marking the feed store damaged when
/// appropriate); scratch spool/sorter/decode failures route through [`staging_err`] and never
/// mark the feed store damaged.
pub struct OrderStream {
    reg: Arc<Registry>,
    report_damage: bool,
    feed: String,
    run: i64,
    view: Arc<FeedView>,
    damage_marks_at_open: u64,
    state: OrderState,
    buf: Vec<u8>,
    ts: TsCache,
}

impl OrderStream {
    /// Opens an [`OrderStream`] with the default [`ORDER_SORT_BYTES`] (16 MiB) sort budget.
    pub fn open(
        reg: Arc<Registry>,
        feed: &str,
        run: i64,
        report_damage: bool,
    ) -> Result<Option<OrderStream>> {
        OrderStream::open_with_budget(reg, feed, run, ORDER_SORT_BYTES, report_damage)
    }

    /// Opens an [`OrderStream`] with an explicit external-sort memory budget (tests).
    pub fn open_with_budget(
        reg: Arc<Registry>,
        feed: &str,
        run: i64,
        budget: usize,
        report_damage: bool,
    ) -> Result<Option<OrderStream>> {
        let Some((view, damage_marks_at_open)) = resolve_view_with_marks(&reg, feed, run)? else {
            return Ok(None);
        };
        let sorter = Sorter::new(reg.fs(), &reg.staging(), "order", budget, order_rec_cmp);
        Ok(Some(OrderStream {
            reg,
            report_damage,
            feed: feed.to_string(),
            run,
            view,
            damage_marks_at_open,
            state: OrderState::Scanning {
                sect: 0,
                merge: None,
                sorter: Some(sorter),
            },
            buf: Vec::new(),
            ts: TsCache::default(),
        }))
    }

    /// Performs one bounded step: either scans up to `scan_budget` segment records (live or closed)
    /// into the external sorter, or drains up to `row_limit` sorted entries. Fails closed after
    /// any error so a caller cannot retry into a truncated result.
    pub fn step(&mut self, scan_budget: usize, row_limit: usize) -> Result<OrderStep> {
        if matches!(self.state, OrderState::Failed) {
            return Err(staging_err(
                &self.view,
                anyhow::anyhow!("order stream failed on an earlier step"),
            ));
        }
        let res = self.step_inner(scan_budget.max(1), row_limit.max(1));
        if res.is_err() {
            self.state = OrderState::Failed;
        }
        res
    }

    fn step_scanning(&mut self, scan_budget: usize, row_limit: usize) -> Result<OrderStep> {
        check_usable_since(
            &self.reg,
            &self.view,
            &self.feed,
            self.run,
            self.damage_marks_at_open,
        )?;
        let OrderState::Scanning { sect, merge, sorter } = &mut self.state else {
            return Ok(OrderStep::Scanning);
        };
        let mut scanned = 0usize;
        while scanned < scan_budget && *sect < Sect::ALL.len() {
            let s = Sect::ALL[*sect];
            let m = merge.get_or_insert_with(|| Merge::streaming(&self.view.segs, s));
            match m
                .pull()
                .map_err(|e| fail_view(&self.reg, self.report_damage, &self.view, e))?
            {
                Some(r) => {
                    scanned += 1;
                    if self.view.live(&r, self.run) {
                        encode_order_rec(&self.view, &r, &mut self.buf)
                            .map_err(|e| staging_err(&self.view, e))?;
                        if let Some(sr) = sorter.as_mut() {
                            sr.push(&self.buf).map_err(|e| staging_err(&self.view, e))?;
                        }
                    }
                }
                None => {
                    *merge = None;
                    *sect += 1;
                }
            }
        }
        if *sect >= Sect::ALL.len() {
            let sr = sorter
                .take()
                .ok_or_else(|| staging_err(&self.view, anyhow::anyhow!("order sorter missing")))?;
            let sm = sr.into_merge().map_err(|e| staging_err(&self.view, e))?;
            self.state = OrderState::Merging(Box::new(sm));
            if scanned == 0 {
                // Empty feed: finish immediately without extra empty steps.
                return self.step_inner(scan_budget, row_limit);
            }
        }
        Ok(OrderStep::Scanning)
    }

    fn step_draining(&mut self, row_limit: usize) -> Result<OrderStep> {
        check_usable_since(
            &self.reg,
            &self.view,
            &self.feed,
            self.run,
            self.damage_marks_at_open,
        )?;
        let OrderState::Draining { sorted } = &mut self.state else {
            return Ok(OrderStep::Rows {
                entries: Vec::new(),
                done: true,
            });
        };
        let mut entries = Vec::with_capacity(row_limit.min(4096));
        let mut done = false;
        while entries.len() < row_limit {
            match sorted.pull().map_err(|e| staging_err(&self.view, e))? {
                Some(rec) => {
                    let e = decode_order_rec(rec, &self.view, &mut self.ts)
                        .map_err(|e| staging_err(&self.view, e))?;
                    entries.push(e);
                }
                None => {
                    done = true;
                    break;
                }
            }
        }
        if done {
            self.state = OrderState::Done;
        }
        Ok(OrderStep::Rows { entries, done })
    }

    fn step_inner(&mut self, scan_budget: usize, row_limit: usize) -> Result<OrderStep> {
        match &mut self.state {
            OrderState::Scanning { .. } => self.step_scanning(scan_budget, row_limit),
            OrderState::Merging(sm) => {
                check_usable_since(
                    &self.reg,
                    &self.view,
                    &self.feed,
                    self.run,
                    self.damage_marks_at_open,
                )?;
                match sm.step(scan_budget).map_err(|e| staging_err(&self.view, e))? {
                    None => Ok(OrderStep::Scanning),
                    Some(sorted) => {
                        self.state = OrderState::Draining { sorted };
                        self.step_inner(scan_budget, row_limit)
                    }
                }
            }
            OrderState::Draining { .. } => self.step_draining(row_limit),
            OrderState::Done => Ok(OrderStep::Rows {
                entries: Vec::new(),
                done: true,
            }),
            OrderState::Failed => Err(staging_err(
                &self.view,
                anyhow::anyhow!("order stream failed on an earlier step"),
            )),
        }
    }
}

const _: () = {
    fn assert_send_static<T: Send + 'static>() {}
    fn check() {
        assert_send_static::<OrderedEntries>();
        assert_send_static::<OrderStream>();
    }
    let _ = check;
};

#[cfg(test)]
mod tests {
    use std::path::Path;

    use picket_rules::Kind;
    use picket_rules::ip::IpRange;
    use picket_rules::name::reverse_dotted;
    use rusqlite::params;

    use super::super::HEAD;
    use super::super::sql::SqlEntries;
    use super::*;
    use crate::db::DbOptions;
    use crate::db::schema::{CORE, create_fresh};
    use crate::store::control::{self, Head, SegKind, SegRow};
    use crate::store::record::tests::run as at_run;
    use crate::store::record::{RunRef, Seen};
    use crate::store::segment::tests::mem;
    use crate::store::view::Rewrite;
    use crate::store::view::tests::Rng;

    const DAY: i64 = 86_400_000_000;

    /// The same entries in `feed_entries` and in segment files.
    struct World {
        _tmp: tempfile::TempDir,
        c: Connection,
        reg: Arc<Registry>,
        /// Every entry written, with the feed it was written under.
        all: Vec<(String, Rec)>,
        /// The open entries of each feed's live store.
        open: Vec<(String, Rec)>,
        next_id: u64,
        next_run: u64,
        files: u64,
    }

    #[test]
    fn ordered_build_lookups_read_each_feed_block_once_per_pass() {
        use crate::store::fs::Op;
        use crate::store::record::tests::name;
        use crate::store::segment::tests::write;

        let w = World::new();
        let (fs, mem) = mem();
        let reg = Registry::new(fs.clone(), Path::new("/d"));
        let recs: Vec<_> = (0..2048)
            .map(|i| {
                // Longer records in the second half make full blocks grow past the first one.
                let suffix = if i < 1024 { "" } else { "-longer-hostname" };
                name(i + 1, &format!("n{i:04}{suffix}.example"), 4)
            })
            .collect();
        let keys: Vec<_> = recs.iter().map(|r| r.key.clone()).collect();
        let path = "/d/staging/ordered.seg";
        write(&fs, path, recs);
        let seg = Segment::open(&fs, Path::new(path), None).unwrap();
        seg.filter().unwrap();
        let segs = vec![seg];
        let row = control::ensure_store(&w.c, "feed").unwrap();
        reg.install(row.view(segs.clone()));
        let src = SegEntries::new(&w.c, reg);
        let feeds = [("feed", HEAD)];

        mem.count_only(&[Op::Read]);
        let before = mem.calls();
        let mut pass = Merge::new(&segs, Sect::Plain);
        while pass.pull().unwrap().is_some() {}
        let sequential = mem.calls() - before;
        assert!(sequential > 0);

        let check = |key: &str| {
            let mut matches = 0;
            src.at_key(&feeds, key, false, &mut |_, e| {
                assert_eq!(e.key, key);
                matches += 1;
                ControlFlow::Continue(())
            })
            .unwrap();
            assert_eq!(matches, 1);
        };
        let before = mem.calls();
        for key in &keys {
            check(key);
        }
        let reads = mem.calls() - before;
        assert!(
            reads <= sequential,
            "point reads took {reads} reads vs {sequential} sequential"
        );

        let before = mem.calls();
        for key in &keys {
            assert!(
                src.keys_between(&feeds, &format!("{key}."), &format!("{key}/"), 1)
                    .unwrap()
                    .is_empty()
            );
        }
        let reads = mem.calls() - before;
        assert!(
            reads <= sequential,
            "descendant reads took {reads} reads vs {sequential} sequential"
        );

        // Repeating or seeking back after exhaustion must return every match again.
        for key in [&keys[0], &keys[0], &keys[2000], &keys[42]] {
            check(key);
        }
        assert_eq!(
            src.keys_between(&feeds, "example.", "example/", 2).unwrap(),
            keys[..2]
        );
    }

    fn pick(rng: &mut Rng, n: usize) -> usize {
        usize::try_from(rng.below(n as u64)).unwrap()
    }

    /// A rule from a small universe: names, allows, rewrites, entity rules, host mappings,
    /// patterns (some that look like addresses), `$badfilter` with and without an address,
    /// address rules, numeric keys, browser rules.
    fn rule(rng: &mut Rng, id: u64, run: RunRef) -> Rec {
        let h = rng.below(20);
        let name = reverse_dotted(&format!("h{h}.example"));
        let net = format!("10.0.{h}.0/24");
        let host = format!("192.0.2.{h}");
        let (rule_type, kind, key, flags, value) = match rng.below(16) {
            0 | 1 => (RuleType::Ip, Kind::IpRange, net, 1, "{}"),
            2 => (RuleType::Ip, Kind::IpLiteral, host, 1, "{}"),
            3 => (RuleType::Dns, Kind::Name, name, 4, "{}"),
            4 => (RuleType::Dns, Kind::Name, name, 3, "{\"dnsrewrite\":\"x\"}"),
            5 => (RuleType::Dns, Kind::Pattern, host, 3, "{}"),
            6 | 7 => (
                RuleType::Browser,
                Kind::Cosmetic,
                name,
                0,
                "{\"selector\":\".ad\"}",
            ),
            8 => (RuleType::Dns, Kind::HostMapping, name, 3, "{}"),
            9 => (RuleType::Dns, Kind::Badfilter, name, 3, "{}"),
            10 => (RuleType::Ip, Kind::Badfilter, net, 1, "{}"),
            11 => (RuleType::Dns, Kind::Name, format!("{h}.numeric"), 3, "{}"),
            12 => (RuleType::Dns, Kind::Regex, format!("/ads{h}/"), 3, "{}"),
            13 => (
                RuleType::Dns,
                Kind::Name,
                name,
                3,
                "{\"denyallow_entities\":[\"e\"]}",
            ),
            _ => (RuleType::Dns, Kind::Name, name, 3, "{}"),
        };
        let addr = (rule_type == RuleType::Ip).then(|| {
            let r = IpRange::parse(&key).unwrap();
            (r.first_bytes(), r.last_bytes())
        });
        Rec {
            id,
            rule_type,
            kind,
            raw: format!("{key} as line {id}"),
            key,
            flags,
            value_json: value.to_string(),
            line_no: (rng.below(6) != 0).then(|| rng.below(40)),
            place: (rng.below(6) == 0).then(|| signed(rng.below(40 << 32)) - (4 << 32)),
            first_run: run,
            first_seen: (rng.below(3) == 0).then(|| run.at - DAY * i64::try_from(rng.below(9)).unwrap()),
            removed: None,
            seen: Seen::First,
            dropped: None,
            addr,
        }
    }

    fn same_rule(a: &Rec, b: &Rec) -> bool {
        a.sect() == b.sect() && a.ident().order(&b.ident()) == Ordering::Equal
    }

    impl World {
        fn new() -> World {
            let tmp = tempfile::tempdir().unwrap();
            let opts = DbOptions::core(tmp.path());
            create_fresh(&opts, &CORE).unwrap();
            let c = Connection::open(&opts.path).unwrap();
            // The table the reference source reads.
            c.execute_batch(super::super::sql::TABLE).unwrap();
            let (fs, _mem) = mem();
            World {
                _tmp: tmp,
                c,
                reg: Registry::new(fs, Path::new("/d")),
                all: Vec::new(),
                open: Vec::new(),
                next_id: 1,
                next_run: 3,
                files: 100,
            }
        }

        fn sql_insert(&self, feed: &str, r: &Rec) {
            self.c
                .execute(
                    "INSERT INTO feed_entries(id, feed_id, rule_type, key, kind, flags, value_json, raw, line_no, place,
                        first_run, last_seen_run, last_seen_at, first_seen_at, ip_first, ip_last)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11, ?12, ?12, ?13, ?14)",
                    params![
                        signed(r.id),
                        feed,
                        r.rule_type.as_str(),
                        r.key,
                        r.kind.as_str(),
                        r.flags,
                        r.value_json,
                        r.raw,
                        r.line_no.map(signed),
                        r.place(),
                        signed(r.first_run.id),
                        ts_us(r.first_seen_us()),
                        r.addr.map(|a| a.0.to_vec()),
                        r.addr.map(|a| a.1.to_vec()),
                    ],
                )
                .unwrap();
        }

        /// One applied run of `feed`: closes some of its open entries and adds `adds` rules it
        /// does not have open. `range`: whether the run's row says which ids it reserved.
        fn run(&mut self, rng: &mut Rng, feed: &str, adds: u64, range: bool) {
            let run = at_run(self.next_run);
            self.next_run += 1;
            let mut touched = Vec::new();
            let mut kept = Vec::new();
            for (f, mut r) in std::mem::take(&mut self.open) {
                if f == feed && rng.below(5) == 0 {
                    r.removed = Some(run);
                    self.c
                        .execute(
                            "UPDATE feed_entries SET removed_run = ?1 WHERE id = ?2",
                            params![signed(run.id), signed(r.id)],
                        )
                        .unwrap();
                    touched.push(r);
                } else {
                    kept.push((f, r));
                }
            }
            self.open = kept;
            let first_id = self.next_id;
            for _ in 0..adds {
                let r = rule(rng, self.next_id, run);
                if self.open.iter().any(|(f, o)| f == feed && same_rule(o, &r)) {
                    continue;
                }
                self.next_id += 1;
                self.sql_insert(feed, &r);
                self.open.push((feed.to_string(), r.clone()));
                self.all.push((feed.to_string(), r.clone()));
                touched.push(r);
            }
            let ids = range.then_some((signed(first_id), signed(self.next_id - first_id)));
            self.c
                .execute(
                    "INSERT INTO feed_runs(id, feed_id, status, kind, first_id, id_count)
                     VALUES (?1, ?2, 'accepted', 'download', ?3, ?4)",
                    params![signed(run.id), feed, ids.map(|i| i.0), ids.map(|i| i.1)],
                )
                .unwrap();

            let row = control::ensure_store(&self.c, feed).unwrap();
            let view = self
                .reg
                .live(feed)
                .unwrap_or_else(|| self.reg.install(row.view(Vec::new())));
            let mut segs = view.segs.clone();
            let mut seg_row = None;
            if !touched.is_empty() {
                self.files += 1;
                let file = SegKind::Delta.file_name(self.files);
                let s = control::tests::placed(&self.reg, row.dir, &file, SegKind::Delta, run.id, touched);
                segs.push(self.reg.open_segment(row.dir, &file, s.expect()).unwrap());
                seg_row = Some(s);
            }
            let head = Head {
                run: run.id,
                changed: seg_row.is_some(),
                open: [0; 3],
                by_kind: crate::store::feed::MatchKindCounts::default(),
                listed: [None; 3],
                dropped_min: [None; 3],
            };
            let row = control::publish_run(&self.c, row.dir, row.head_run, seg_row.as_ref(), &head).unwrap();
            self.reg.install(row.view(segs));
        }

        /// The feed is deleted: the purge closes its entries under a run of its own and moves
        /// its runs to the tombstone id; the store is closed at that run, nothing rewritten.
        fn delete(&mut self, feed: &str) {
            let d = self.next_run;
            self.next_run += 1;
            self.c
                .execute(
                    "UPDATE feed_entries SET removed_run = ?1 WHERE feed_id = ?2 AND removed_run IS NULL",
                    params![signed(d), feed],
                )
                .unwrap();
            self.c
                .execute(
                    "UPDATE feed_runs SET feed_id = ?1 WHERE feed_id = ?2",
                    params![format!("{feed}#{d}"), feed],
                )
                .unwrap();
            let view = self.reg.live(feed).unwrap();
            let row = control::close_store(&self.c, feed, d).unwrap().unwrap();
            self.reg.install(row.view(view.segs.clone()));
            self.open.retain(|(f, _)| f != feed);
        }

        /// Merges the feed's segments `from..` into one, as the maintenance job does.
        fn merge(&mut self, feed: &str, from: usize) {
            let view = self.reg.live(feed).unwrap();
            let old = view.segs.get(from..).unwrap().to_vec();
            if old.len() < 2 {
                return;
            }
            self.files += 1;
            let file = SegKind::Merged.file_name(self.files);
            let staged = self.reg.staging().join(&file);
            let mut rw = Rewrite::start(self.reg.fs(), old.clone(), &staged, &self.reg.staging()).unwrap();
            let meta = loop {
                if let Some(m) = rw.step(50, &mut |_| true).unwrap() {
                    break m;
                }
            };
            control::place(
                &self.reg,
                control::Temp::at(self.reg.fs(), staged),
                view.dir,
                &file,
            )
            .unwrap()
            .keep();
            let row = SegRow::of(file.clone(), SegKind::Merged, view.head_run, &meta);
            let names: Vec<String> = old
                .iter()
                .map(|s| s.path().file_name().unwrap().to_string_lossy().into_owned())
                .collect();
            assert!(control::replace_segments(&self.c, view.dir, &names, Some(&row), None).unwrap());
            let mut segs = view.segs.get(..from).unwrap().to_vec();
            segs.push(self.reg.open_segment(view.dir, &file, row.expect()).unwrap());
            let row = control::store(&self.c, view.dir).unwrap().unwrap();
            self.reg.install(row.view(segs));
        }

        /// Both sources asked the same question.
        fn same<T: PartialEq + std::fmt::Debug>(&self, what: &str, read: impl Fn(&dyn EntrySource) -> T) {
            let sql = read(&SqlEntries::new(&self.c));
            let seg = read(&SegEntries::new(&self.c, self.reg.clone()));
            assert_eq!(seg, sql, "{what}");
        }
    }

    fn by_id(mut v: Vec<Entry>) -> Vec<Entry> {
        v.sort_by_key(|e| e.id);
        v
    }

    /// Every page of a paged read: each is full, or the last.
    fn drain<C>(limit: usize, mut read: impl FnMut(Option<&C>) -> Page<C>) -> Vec<Entry> {
        let mut out = Vec::new();
        let mut cursor: Option<C> = None;
        loop {
            let page = read(cursor.as_ref());
            assert!(page.entries.len() <= limit);
            assert_eq!(page.next.is_none(), page.entries.len() < limit);
            out.extend(page.entries);
            match page.next {
                Some(c) => cursor = Some(c),
                None => return out,
            }
        }
    }

    /// Every page of a [`EntrySource::feed_keys_bounded`] read: a page may be short, or empty,
    /// before the end. Returns the entries and the number of pages.
    fn drain_bounded(
        limit: usize,
        mut read: impl FnMut(Option<&KeyCursor>) -> Page<KeyCursor>,
    ) -> (Vec<Entry>, usize) {
        let mut out = Vec::new();
        let mut cursor: Option<KeyCursor> = None;
        let mut pages = 0;
        loop {
            let page = read(cursor.as_ref());
            pages += 1;
            assert!(page.entries.len() <= limit);
            if page.entries.len() == limit {
                assert!(page.next.is_some(), "a full page is never the last");
            }
            out.extend(page.entries);
            match page.next {
                Some(c) => {
                    assert!(cursor.as_ref() != Some(&c), "a bounded page must move its cursor");
                    cursor = Some(c);
                }
                None => return (out, pages),
            }
        }
    }

    fn compare(w: &World, rng: &mut Rng) {
        let feeds = ["a", "b", "nope"];
        let last = signed(w.next_run);
        let mut runs = vec![HEAD, 0, last];
        for _ in 0..4 {
            runs.push(signed(rng.below(w.next_run + 1)));
        }
        let mut keys: Vec<&str> = w.all.iter().map(|(_, r)| r.key.as_str()).collect();
        keys.extend(["absent", "10.0.0.0/25", "192.0.2.300"]);
        keys.sort_unstable();
        keys.dedup();

        // Lookups by key and by address, with a feed named at two runs.
        for (n, key) in keys.iter().enumerate() {
            let pairs = [
                ("a", runs[pick(rng, runs.len())]),
                ("b", runs[pick(rng, runs.len())]),
                ("a", runs[pick(rng, runs.len())]),
                ("nope", HEAD),
            ];
            let raw = n % 2 == 0;
            w.same(&format!("at_key {key} {pairs:?}"), |s| {
                let mut got = Vec::new();
                s.at_key(&pairs, key, raw, &mut |i, e| {
                    got.push((i, e));
                    ControlFlow::Continue(())
                })
                .unwrap();
                got.sort_by_key(|(i, e)| (*i, e.id));
                got
            });
            w.same(&format!("at_key_stream {key} {pairs:?}"), |s| {
                let mut got = Vec::new();
                s.at_key_stream(&pairs, key, raw, &mut |i, e| {
                    got.push((i, e));
                    ControlFlow::Continue(())
                })
                .unwrap();
                got.sort_by_key(|(i, e)| (*i, e.id));
                got
            });
            if let Some(first) = IpRange::parse(key).map(|r| r.first_bytes()) {
                w.same(&format!("ip_at {key} {pairs:?}"), |s| {
                    let mut got = Vec::new();
                    s.ip_at(&pairs, &first, raw, &mut |i, e| {
                        got.push((i, e));
                        ControlFlow::Continue(())
                    })
                    .unwrap();
                    got.sort_by_key(|(i, e)| (*i, e.id));
                    got
                });
            }
        }

        for feed in feeds {
            for run in &runs {
                let at = (feed, *run);
                // Keys in order, exactly, at every page size (one entry a page at the head).
                let limits: &[usize] = if *run == HEAD { &[1, 7, 1000] } else { &[7, 1000] };
                for t in RuleType::ALL {
                    for filter in [KeyFilter::All, KeyFilter::KeyedBlocks] {
                        for range in [None, Some(("example.h1", "example.h4")), Some(("1", "2"))] {
                            for limit in limits.iter().copied() {
                                w.same(
                                    &format!("feed_keys {at:?} {t:?} {filter:?} {range:?} {limit}"),
                                    |s| {
                                        drain(limit, |c| s.feed_keys(at, t, range, filter, c, limit).unwrap())
                                    },
                                );
                                // Bounded pages end early, but together they hold the same.
                                for scan in [1, 3] {
                                    w.same(
                                        &format!(
                                            "feed_keys_bounded {at:?} {t:?} {filter:?} {range:?} {limit} {scan}"
                                        ),
                                        |s| {
                                            drain_bounded(limit, |c| {
                                                s.feed_keys_bounded(at, t, range, filter, c, limit, scan)
                                                    .unwrap()
                                            })
                                            .0
                                        },
                                    );
                                }
                            }
                        }
                    }
                }
                for limit in limits.iter().copied() {
                    w.same(&format!("order_page {at:?} {limit}"), |s| {
                        drain(limit, |c| s.order_page(at, c, limit).unwrap())
                    });
                    w.same(&format!("ip_scan {at:?} {limit}"), |s| {
                        by_id(drain(limit, |c| s.ip_scan(at, c, limit).unwrap()))
                    });
                }
                for sel in [
                    Special::Patterns,
                    Special::IpRules,
                    Special::Rewrites,
                    Special::Entities,
                    Special::Exceptions,
                    Special::Badfilters,
                    Special::NumericKeys,
                    Special::HostMappings,
                    Special::Conditions,
                ] {
                    w.same(&format!("special {at:?} {sel:?}"), |s| {
                        let mut got = Vec::new();
                        s.special(at, sel, &mut |e| {
                            got.push(e);
                            ControlFlow::Continue(())
                        })
                        .unwrap();
                        by_id(got)
                    });
                }
            }
        }

        for (after, hi, limit) in [("", "zzz", 1000), ("example.h1", "example.h5", 3), ("0", ":", 5)] {
            let pairs = [("a", runs[pick(rng, runs.len())]), ("b", HEAD), ("nope", HEAD)];
            w.same(&format!("keys_between {after} {hi} {pairs:?}"), |s| {
                s.keys_between(&pairs, after, hi, limit).unwrap()
            });
        }

        // What ranges of runs added and closed, and what each run added.
        for feed in feeds {
            for _ in 0..6 {
                let from = signed(rng.below(w.next_run));
                let to = from + signed(rng.below(6));
                for by_removed in [false, true] {
                    for limit in [2, 1000] {
                        w.same(
                            &format!("changed_page {feed} ({from}, {to}] {by_removed} {limit}"),
                            |s| {
                                by_id(drain(limit, |c| {
                                    s.changed_page(feed, from, to, by_removed, c, limit).unwrap()
                                }))
                            },
                        );
                    }
                }
            }
            for run in 0..=last {
                for (n, sel) in [Added::Any, Added::Keys, Added::Addresses, Added::Patterns]
                    .into_iter()
                    .enumerate()
                {
                    w.same(&format!("added_by {feed} {run} {sel:?}"), |s| {
                        let mut got = Vec::new();
                        s.added_by(feed, run, sel, n % 2 == 0, &mut |e| {
                            got.push(e);
                            ControlFlow::Continue(())
                        })
                        .unwrap();
                        by_id(got)
                    });
                }
            }
        }

        // One entry by its identity, and by its id.
        for (feed, r) in &w.all {
            let feed = feed.as_str();
            let ident = Ident {
                rule_type: r.rule_type.as_str(),
                kind: r.kind.as_str(),
                key: &r.key,
                flags: r.flags,
                value_json: &r.value_json,
            };
            let run = runs[pick(rng, runs.len())];
            w.same(&format!("identity_at {feed} {run} {ident:?}"), |s| {
                (
                    s.identity_at((feed, run), &ident).unwrap(),
                    s.identity_at((feed, HEAD), &ident).unwrap(),
                    s.identity_at(("b", run), &ident).unwrap(),
                )
            });
            w.same(&format!("raw_of {}", r.id), |s| {
                (
                    s.raw_of(("a", HEAD), signed(r.id)).unwrap(),
                    s.raw_of(("b", 4), signed(r.id)).unwrap(),
                )
            });
        }
        w.same("raw_of absent", |s| s.raw_of(("a", HEAD), 1_000_000).unwrap());
    }

    #[test]
    fn both_sources_answer_every_read_alike() {
        for seed in 1..=3u64 {
            let mut rng = Rng(seed * 48_271);
            let mut w = World::new();
            // Two feeds whose runs interleave; small runs among large ones, some whose row no
            // longer says which ids it reserved.
            for n in 0..6u64 {
                w.run(&mut rng, "a", 30, n % 2 == 0);
                w.run(&mut rng, "b", if n == 3 { 2 } else { 25 }, n % 3 != 0);
            }
            w.run(&mut rng, "b", 1, true);
            compare(&w, &mut rng);

            // Deltas merged: the view is the same entries in fewer files.
            w.merge("a", 2);
            w.merge("b", 0);
            w.run(&mut rng, "a", 2, true);
            compare(&w, &mut rng);

            // A feed deleted and created again under its id: the old store still answers for
            // the runs it had.
            w.delete("a");
            compare(&w, &mut rng);
            w.run(&mut rng, "a", 20, true);
            w.run(&mut rng, "b", 10, false);
            w.run(&mut rng, "a", 5, true);
            compare(&w, &mut rng);
        }
    }

    /// #64: an `ip` feed of plain addresses holds no keyed block, so an unbounded keyed-blocks
    /// page reads the whole address section to say so. A bounded one stops at its budget with
    /// an empty page and a cursor, and its pages together find the one literal.
    #[test]
    fn a_bounded_key_scan_yields_on_an_address_feed_without_keyed_blocks() {
        use crate::store::record::tests::cidr;
        use crate::store::segment::tests::write;

        let w = World::new();
        let (fs, _mem) = mem();
        let reg = Registry::new(fs.clone(), Path::new("/d"));
        let mut recs: Vec<Rec> = (0..1000u64)
            .map(|i| cidr(i + 1, &format!("10.{}.{}.0/24", i / 256, i % 256), 1))
            .collect();
        let mut lit = cidr(5000, "192.0.2.7", 1);
        lit.kind = Kind::IpLiteral;
        lit.raw = "||192.0.2.7^".to_string();
        recs.push(lit);
        write(&fs, "/d/staging/addrs.seg", recs);
        let seg = Segment::open(&fs, Path::new("/d/staging/addrs.seg"), None).unwrap();
        let row = control::ensure_store(&w.c, "ips").unwrap();
        reg.install(row.view(vec![seg]));
        let s = SegEntries::new(&w.c, reg);
        let at = ("ips", HEAD);

        let first = s
            .feed_keys_bounded(at, RuleType::Ip, None, KeyFilter::KeyedBlocks, None, 50, 100)
            .unwrap();
        assert!(
            first.entries.is_empty(),
            "no keyed block among the first 100 addresses"
        );
        assert!(
            first.next.is_some(),
            "the budget ends the page before the feed does"
        );

        let (got, pages) = drain_bounded(50, |c| {
            s.feed_keys_bounded(at, RuleType::Ip, None, KeyFilter::KeyedBlocks, c, 50, 100)
                .unwrap()
        });
        let all = s
            .feed_keys(at, RuleType::Ip, None, KeyFilter::KeyedBlocks, None, 50)
            .unwrap();
        assert_eq!(got, all.entries);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].kind, Kind::IpLiteral);
        assert!(
            (10..=12).contains(&pages),
            "1001 records at 100 a page took {pages} pages"
        );
    }

    /// #64: a bounded page resumes an address scan by first address, so the ranges that share
    /// one (CIDRs of every length from one start) are read again on each page. They count
    /// toward its budget, and every page still moves forward and the pages together hold the
    /// unbounded read.
    #[test]
    fn a_bounded_address_scan_resumes_across_ranges_sharing_a_first_address() {
        use crate::store::record::tests::cidr;
        use crate::store::segment::tests::write;

        let w = World::new();
        let (fs, _mem) = mem();
        let reg = Registry::new(fs.clone(), Path::new("/d"));
        let mut recs: Vec<Rec> = (8..=32u64)
            .map(|len| cidr(len, &format!("10.0.0.0/{len}"), 1))
            .collect();
        recs.extend((1..20u64).map(|i| cidr(100 + i, &format!("10.0.{i}.0/24"), 1)));
        write(&fs, "/d/staging/starts.seg", recs);
        let seg = Segment::open(&fs, Path::new("/d/staging/starts.seg"), None).unwrap();
        let row = control::ensure_store(&w.c, "ips").unwrap();
        reg.install(row.view(vec![seg]));
        let s = SegEntries::new(&w.c, reg);
        let at = ("ips", HEAD);
        let all = s
            .feed_keys(at, RuleType::Ip, None, KeyFilter::All, None, 1000)
            .unwrap()
            .entries;
        assert_eq!(all.len(), 25 + 19);
        for (limit, scan) in [(1000, 1), (1000, 3), (2, 4), (7, 2)] {
            let (got, pages) = drain_bounded(limit, |c| {
                s.feed_keys_bounded(at, RuleType::Ip, None, KeyFilter::All, c, limit, scan)
                    .unwrap()
            });
            assert_eq!(got, all, "limit {limit} scan {scan}");
            assert!(pages <= all.len() + 1, "limit {limit} scan {scan}: {pages} pages");
        }
    }

    #[test]
    fn diagnostic_reads_report_damage_without_marking_the_live_store() {
        use crate::entries::Entries;
        use crate::store::record::tests::name;
        use crate::store::segment::tests::write;
        let w = World::new();
        let (fs, mem) = mem();
        let reg = Registry::new(fs.clone(), Path::new("/d"));
        let named = name(1, "damage.example", 4);
        let key = named.key.clone();
        let mut pattern = name(2, "pattern.example", 4);
        pattern.kind = picket_rules::Kind::Pattern;
        pattern.key = "*damage*".into();
        let path = Path::new("/d/staging/damaged.seg");
        write(&fs, path.to_str().unwrap(), vec![named, pattern]);
        let seg = Segment::open(&fs, path, None).unwrap();
        let row = control::ensure_store(&w.c, "feed").unwrap();
        let dir = row.dir;
        reg.install(row.view(vec![seg]));
        mem.overwrite(path, &[]);
        let entries = Entries::new(reg.clone());
        let diagnostic = entries.diagnostic();
        let source = diagnostic.open(&w.c);
        assert!(
            source
                .at_key_stream(&[("feed", HEAD)], &key, false, &mut |_, _| ControlFlow::Continue(
                    ()
                ))
                .is_err()
        );
        assert!(!reg.is_damaged(dir));
        assert!(
            source
                .special(("feed", HEAD), Special::Patterns, &mut |_| ControlFlow::Continue(
                    ()
                ))
                .is_err()
        );
        assert!(!reg.is_damaged(dir));
        assert!(
            entries
                .open(&w.c)
                .at_key_stream(&[("feed", HEAD)], &key, false, &mut |_, _| ControlFlow::Continue(
                    ()
                ))
                .is_err()
        );
        assert!(
            reg.is_damaged(dir),
            "normal serving/build reads retain their repair reporting"
        );
    }

    #[test]
    fn a_run_below_the_floor_is_unavailable_and_a_damaged_store_fails() {
        let mut rng = Rng(5);
        let mut w = World::new();
        for _ in 0..4 {
            w.run(&mut rng, "a", 10, true);
        }
        // Runs 3 to 6. A fold dropped what runs below 5 would need.
        let view = w.reg.live("a").unwrap();
        let mut folded = (*view).clone();
        folded.floor_run = 5;
        w.reg.install(folded);
        let s = SegEntries::new(&w.c, w.reg.clone());
        let keep = &mut |_: usize, _: Entry| ControlFlow::Continue(());
        let unavailable =
            |r: Result<()>| matches!(r, Err(Error::Unavailable { ref feed, run }) if feed == "a" && run < 5);
        assert!(unavailable(s.at_key(&[("a", 4)], "example.h1", false, keep)));
        assert!(unavailable(s.special(("a", 3), Special::Patterns, &mut |_| {
            ControlFlow::Continue(())
        })));
        assert!(unavailable(s.changed_page("a", 4, 6, true, None, 10).map(|_| ())));
        assert!(unavailable(s.added_by("a", 4, Added::Any, false, &mut |_| {
            ControlFlow::Continue(())
        })));
        for run in [5, 6, HEAD] {
            s.at_key(&[("a", run)], "example.h1", false, keep).unwrap();
        }
        s.changed_page("a", 5, 6, true, None, 10).unwrap();
        // Before the store's first run nothing existed: nothing a fold dropped is missed.
        s.changed_page("a", 2, 6, true, None, 10).unwrap();
        // A range that starts before the store but ends below its floor may miss what a fold
        // dropped.
        for by_removed in [false, true] {
            assert!(unavailable(
                s.changed_page("a", 2, 4, by_removed, None, 10).map(|_| ())
            ));
        }
        // A feed without a store has no entries; that is not an error.
        s.at_key(&[("nope", 4)], "example.h1", false, keep).unwrap();

        w.reg.mark_damaged(view.dir, "a test");
        assert!(matches!(
            s.at_key(&[("a", HEAD)], "example.h1", false, keep),
            Err(Error::Store(_))
        ));
        assert!(matches!(s.raw_of(("a", HEAD), 1), Err(Error::Store(_))));
    }

    #[test]
    fn ordered_entries_24_feeds_scaling_and_edge_keys() {
        use crate::store::fs::Op;
        use crate::store::record::tests::{cidr, name};
        use crate::store::segment::tests::write;

        let w = World::new();
        let (fs, mem) = mem();
        let reg = Registry::new(fs.clone(), Path::new("/d"));

        // 24 feeds × 2 segments each (48 segments > old 16-slot FIFO SeekCache).
        let mut feed_names = Vec::new();
        let mut all_keys = Vec::new();
        let mut next_id = 1u64;
        for f in 0..24usize {
            let fname = format!("f{f:02}");
            let mut segs = Vec::new();
            for s in 0..2usize {
                let mut recs = Vec::new();
                for k in 0..80usize {
                    let host = format!("h{k:03}.f{f:02}s{s}.example");
                    let r = name(next_id, &host, (s + 1) as u64);
                    all_keys.push(r.key.clone());
                    recs.push(r);
                    next_id += 1;
                }
                if f == 0 && s == 0 {
                    for host in ["ads.com", "sub.ads.com", "ads-click.com", "sub.ads-click.com"] {
                        let r = name(next_id, host, 1);
                        all_keys.push(r.key.clone());
                        recs.push(r);
                        next_id += 1;
                    }
                }
                if f == 1 && s == 1 {
                    let mut lit = cidr(next_id, "1.2.3.4", 2);
                    lit.kind = Kind::IpLiteral;
                    lit.raw = "||1.2.3.4^".to_string();
                    lit.value_json = "{\"pattern\":\"||1.2.3.4^\"}".to_string();
                    recs.push(lit);
                    next_id += 1;
                }
                let p = format!("/d/staging/{fname}-s{s}.seg");
                write(&fs, &p, recs);
                let seg = Segment::open(&fs, Path::new(&p), None).unwrap();
                seg.filter().unwrap();
                segs.push(seg);
            }
            let row = control::ensure_store(&w.c, &fname).unwrap();
            reg.install(row.view(segs));
            feed_names.push(fname);
        }

        all_keys.sort();
        all_keys.dedup();
        let pairs: Vec<(&str, i64)> = feed_names.iter().map(|f| (f.as_str(), HEAD)).collect();
        let mut ordered = OrderedEntries::open(reg.clone(), &pairs, true).unwrap();

        mem.count_only(&[Op::Read]);
        let reads_before = mem.calls();
        for key in &all_keys {
            let mut hits = 0usize;
            ordered
                .at_key(key, false, &mut |_, e| {
                    assert_eq!(e.key, *key);
                    hits += 1;
                    ControlFlow::Continue(())
                })
                .unwrap();
            assert_eq!(hits, 1, "expected 1 hit for {key}");
        }
        let reads = mem.calls() - reads_before;
        // With 48 segments cached in CLOCK SeekCache, ascending lookups across all keys should
        // read far fewer blocks than key count and achieve high per-reader seek-cache hit ratio.
        assert!(
            reads < (all_keys.len() / 2) as u64,
            "expected bounded reads across 48 segments, got {reads} for {} keys",
            all_keys.len()
        );
        assert!(
            ordered.seek_hits() > ordered.seek_misses(),
            "expected seek cache hits ({}) > misses ({})",
            ordered.seek_hits(),
            ordered.seek_misses()
        );

        // Hyphenated sibling query order: querying `com.ads.` then `com.ads-click.` (`'-' < '.'`)
        // must answer non-destructively without corrupting subsequent queries.
        let sub_ads = ordered.keys_between("com.ads.", "com.ads/", 10).unwrap();
        assert_eq!(sub_ads, vec!["com.ads.sub".to_string()]);
        let sub_hyphen = ordered
            .keys_between("com.ads-click.", "com.ads-click/", 10)
            .unwrap();
        assert_eq!(sub_hyphen, vec!["com.ads-click.sub".to_string()]);
        let sub_f00 = ordered
            .keys_between("example.f00s0.", "example.f00s0/", 5)
            .unwrap();
        assert_eq!(sub_f00.len(), 5);

        // Plain `keys_between` is DNS-only; explicit `ip_mask` discovers IPv4 literal `1.2.3.4` as `"4.3.2.1"`.
        assert!(ordered.keys_between("4.3.", "4.3/", 10).unwrap().is_empty());
        let all_mask = vec![true; pairs.len()];
        let num_desc = ordered
            .keys_between_filtered(&all_mask, Some(&all_mask), "4.3.", "4.3/", 10)
            .unwrap();
        assert_eq!(num_desc, vec!["4.3.2.1".to_string()]);
    }

    #[test]
    fn order_stream_matches_sql_oracle_and_handles_spill_cancel_and_corrupt_staging() {
        let mut rng = Rng(99);
        let mut w = World::new();
        for n in 0..6u64 {
            w.run(&mut rng, "a", 45, n % 2 == 0);
        }
        let sql = SqlEntries::new(&w.c);

        // 1. Exact parity against SQL oracle across small spill budget (forces real disk spills
        //    under `staging/`) and small scan/row budgets.
        let mut oracle = Vec::new();
        let mut cur = None;
        loop {
            let p = sql.order_page(("a", HEAD), cur.as_ref(), 17).unwrap();
            oracle.extend(p.entries);
            match p.next {
                Some(n) => cur = Some(n),
                None => break,
            }
        }
        assert!(oracle.len() > 50);

        let mut stream = OrderStream::open_with_budget(w.reg.clone(), "a", HEAD, 512, true)
            .unwrap()
            .unwrap();
        let mut got = Vec::new();
        let mut saw_scanning = false;
        loop {
            match stream.step(20, 11).unwrap() {
                OrderStep::Scanning => saw_scanning = true,
                OrderStep::Rows { entries, done } => {
                    got.extend(entries);
                    if done {
                        break;
                    }
                }
            }
        }
        assert!(saw_scanning, "expected bounded scanning steps");
        assert_eq!(got, oracle);
        drop(stream);
        assert!(
            w.reg.fs().list(&w.reg.staging()).unwrap().is_empty(),
            "staging directory must be clean after OrderStream completes"
        );

        // 2. Mid-spill drop/cancel and corrupt staging test: write enough entries (> 64 KiB
        //    Sorter::FRAME) so `OrderStream` genuinely spills multiple runs into `staging/`.
        let (fs2, _mem2) = mem();
        let reg2 = Registry::new(fs2.clone(), Path::new("/d"));
        let spill_recs: Vec<Rec> = (0..1800u64)
            .map(|i| {
                let mut r = crate::store::record::tests::name(
                    i + 1,
                    &format!("spill-{i:04}-padding-hostname-for-sorter-frame.example"),
                    1,
                );
                r.line_no = Some(1800 - i);
                r
            })
            .collect();
        crate::store::segment::tests::write(&fs2, "/d/staging/spill.seg", spill_recs);
        let seg2 = Segment::open(&fs2, Path::new("/d/staging/spill.seg"), None).unwrap();
        let row2 = control::ensure_store(&w.c, "spill_feed").unwrap();
        let dir2 = row2.dir;
        reg2.install(row2.view(vec![seg2]));

        let mut cancelled = OrderStream::open_with_budget(reg2.clone(), "spill_feed", HEAD, 1, true)
            .unwrap()
            .unwrap();
        // Step until at least one spill file exists under staging/ (other than spill.seg).
        let mut saw_spill = false;
        for _ in 0..200 {
            let step = cancelled.step(50, 10).unwrap();
            let spills: Vec<String> = reg2
                .fs()
                .list(&reg2.staging())
                .unwrap()
                .into_iter()
                .filter(|f| f != "spill.seg")
                .collect();
            if !spills.is_empty() {
                saw_spill = true;
                break;
            }
            if matches!(step, OrderStep::Rows { done: true, .. }) {
                break;
            }
        }
        assert!(saw_spill, "tiny sort budget should spill files into staging/");
        drop(cancelled);
        let remaining: Vec<String> = reg2
            .fs()
            .list(&reg2.staging())
            .unwrap()
            .into_iter()
            .filter(|f| f != "spill.seg")
            .collect();
        assert!(
            remaining.is_empty(),
            "dropping OrderStream mid-spill must clean staging files: {remaining:?}"
        );

        // 3. Corrupt/missing spill file returns Err WITHOUT marking the feed store damaged.
        let mut broken = OrderStream::open_with_budget(reg2.clone(), "spill_feed", HEAD, 1, true)
            .unwrap()
            .unwrap();
        let mut corrupted = false;
        let mut err_seen = None;
        for _ in 0..400 {
            if !corrupted {
                let spills: Vec<String> = reg2
                    .fs()
                    .list(&reg2.staging())
                    .unwrap()
                    .into_iter()
                    .filter(|f| f != "spill.seg")
                    .collect();
                if let Some(name) = spills.first() {
                    let path = reg2.staging().join(name);
                    reg2.fs().unlink(&path).unwrap();
                    corrupted = true;
                }
            }
            match broken.step(50, 10) {
                Ok(OrderStep::Rows { done: true, .. }) => break,
                Ok(_) => {}
                Err(e) => {
                    err_seen = Some(e);
                    break;
                }
            }
        }
        assert!(corrupted, "expected to unlink a spill file");
        assert!(err_seen.is_some(), "missing spill file must fail OrderStream");
        assert!(
            !reg2.is_damaged(dir2),
            "staging/spill failure must NEVER mark the feed store damaged"
        );
        drop(broken);
        let leftover: Vec<String> = reg2
            .fs()
            .list(&reg2.staging())
            .unwrap()
            .into_iter()
            .filter(|f| f != "spill.seg")
            .collect();
        assert!(leftover.is_empty(), "leftover spill files: {leftover:?}");
    }

    #[test]
    fn seg_entries_at_key_allows_reentrant_callback() {
        use crate::store::record::tests::name;
        use crate::store::segment::tests::write;

        let w = World::new();
        let (fs, _m) = mem();
        let reg = Registry::new(fs.clone(), Path::new("/d"));
        let r1 = name(1, "alpha.example", 1);
        let r2 = name(2, "beta.example", 1);
        write(&fs, "/d/staging/re.seg", vec![r1.clone(), r2.clone()]);
        let seg = Segment::open(&fs, Path::new("/d/staging/re.seg"), None).unwrap();
        let row = control::ensure_store(&w.c, "f").unwrap();
        reg.install(row.view(vec![seg]));

        let src = SegEntries::new(&w.c, reg);
        let mut inner_hits = 0usize;
        let mut outer_hits = 0usize;
        src.at_key(&[("f", HEAD)], &r1.key, false, &mut |_, e| {
            outer_hits += 1;
            assert_eq!(e.key, r1.key);
            // Re-enter `at_key` while inside the callback: must not panic on RefCell borrows.
            src.at_key(&[("f", HEAD)], &r2.key, false, &mut |_, inner| {
                inner_hits += 1;
                assert_eq!(inner.key, r2.key);
                ControlFlow::Continue(())
            })
            .unwrap();
            ControlFlow::Continue(())
        })
        .unwrap();
        assert_eq!(outer_hits, 1);
        assert_eq!(inner_hits, 1);
    }

    #[test]
    fn a_filter_that_does_not_fit_costs_no_reads_per_key() {
        use crate::store::fs::Op;
        use crate::store::record::tests::{cidr, name};
        use crate::store::segment::Gate;
        use crate::store::segment::tests::write;

        const FEEDS: u64 = 4;
        let w = World::new();
        let (fs, mem) = mem();
        let mut keys = BTreeSet::new();
        // Feeds of names and addresses, some of them in several, each larger than a block.
        for f in 0..FEEDS {
            let mut recs: Vec<Rec> = (0..4000u64)
                .filter(|i| i % FEEDS == f || i % 7 == f)
                .map(|i| name(i + 1, &format!("n{i:05}.example"), 4))
                .collect();
            // Three digits each: the order of the texts is that of the addresses.
            recs.extend((100..250u64).map(|i| cidr(i + 5000, &format!("10.{f}.{i}.0/24"), 4)));
            keys.extend(recs.iter().map(|r| r.key.clone()));
            write(&fs, &format!("/d/staging/{f}.seg"), recs);
        }
        let names: Vec<String> = (0..FEEDS).map(|f| format!("f{f}")).collect();
        let feeds: Vec<FeedRun<'_>> = names.iter().map(|n| (n.as_str(), HEAD)).collect();
        // Reads every key in order, the filters under `cap` bytes: what is there, and the reads.
        // Without a block cache, a lookup that doesn't go on from the last one reads its block again.
        let pass = |cap: usize| {
            let gate = Gate::with_block_cache(cap, 64, 0);
            let reg = Registry::new(fs.clone(), Path::new("/d"));
            for (f, feed) in names.iter().enumerate() {
                let path = format!("/d/staging/{f}.seg");
                let seg = Segment::open_with(&fs, Path::new(&path), None, Some(&gate)).unwrap();
                let row = control::ensure_store(&w.c, feed).unwrap();
                reg.install(row.view(vec![seg]));
            }
            let mut ordered = OrderedEntries::open(reg, &feeds, true).unwrap();
            mem.count_only(&[Op::Read]);
            let before = mem.calls();
            let mut found = Vec::new();
            for key in &keys {
                ordered
                    .at_key(key, false, &mut |i, e| {
                        found.push((i, e.id, e.key));
                        ControlFlow::Continue(())
                    })
                    .unwrap();
            }
            (found, mem.calls() - before, gate.filter_bytes())
        };
        let (all, reads, _) = pass(1 << 20);
        assert!(all.len() > keys.len());
        // Room for none, and for one or two of the four.
        for cap in [0, 2 << 10, 4 << 10] {
            let (found, without, filters) = pass(cap);
            assert_eq!(found, all, "cap {cap}");
            assert!(
                without <= reads,
                "cap {cap}: {without} reads, {reads} with every filter"
            );
            assert!(filters <= cap, "cap {cap}: {filters} bytes of filters");
        }
    }

    /// A pass over the keys of very many segments without a filter reads each block about once: it
    /// finds its place in every one of them again.
    #[test]
    fn a_pass_over_very_many_segments_without_filters_reads_each_block_once() {
        use crate::store::fs::Op;
        use crate::store::record::tests::name;
        use crate::store::segment::Gate;
        use crate::store::segment::tests::write;

        const FEEDS: u64 = 600;
        let w = World::new();
        let (fs, mem) = mem();
        let gate = Gate::with_block_cache(0, 512, 0);
        let reg = Registry::new(fs.clone(), Path::new("/d"));
        let mut keys = Vec::new();
        for f in 0..FEEDS {
            // A block and an exception: two sections, of one block each.
            let mut recs: Vec<Rec> = [f, FEEDS + f]
                .map(|i| name(i + 1, &format!("n{i:05}.example"), 4))
                .into();
            recs[1].flags = 4;
            keys.extend(recs.iter().map(|r| r.key.clone()));
            let path = format!("/d/staging/{f}.seg");
            write(&fs, &path, recs);
            let seg = Segment::open_with(&fs, Path::new(&path), None, Some(&gate)).unwrap();
            let row = control::ensure_store(&w.c, &format!("f{f}")).unwrap();
            reg.install(row.view(vec![seg]));
        }
        keys.sort_unstable();
        let names: Vec<String> = (0..FEEDS).map(|f| format!("f{f}")).collect();
        let feeds: Vec<FeedRun<'_>> = names.iter().map(|n| (n.as_str(), HEAD)).collect();
        let mut ordered = OrderedEntries::open(reg, &feeds, true).unwrap();
        mem.count_only(&[Op::Read]);
        let before = mem.calls();
        let mut found = 0;
        for key in &keys {
            ordered
                .at_key(key, false, &mut |_, _| {
                    found += 1;
                    ControlFlow::Continue(())
                })
                .unwrap();
        }
        assert_eq!(found, keys.len());
        let reads = mem.calls() - before;
        assert!(reads <= 2 * FEEDS, "{reads} reads of {} blocks", 2 * FEEDS);
    }

    /// Jobs side by side share the filters: together they stay under the limit, and none makes
    /// another read a filter again and again.
    #[test]
    fn jobs_side_by_side_share_the_filters_within_the_limit() {
        use crate::store::fs::Op;
        use crate::store::record::tests::name;
        use crate::store::segment::Gate;
        use crate::store::segment::tests::write;

        const FEEDS: u64 = 6;
        const JOBS: u64 = 3;
        const CAP: usize = 4 << 10;
        let w = World::new();
        let (fs, mem) = mem();
        let gate = Gate::with_block_cache(CAP, 64, 0);
        let reg = Registry::new(fs.clone(), Path::new("/d"));
        // Feeds of different sizes, with room for a few of their filters.
        for f in 0..FEEDS {
            let recs = (0..3000u64)
                .filter(|i| i % (f + 2) == 0)
                .map(|i| name(i + 1, &format!("n{i:05}.example"), 4));
            let path = format!("/d/staging/{f}.seg");
            write(&fs, &path, recs.collect());
            let seg = Segment::open_with(&fs, Path::new(&path), None, Some(&gate)).unwrap();
            let row = control::ensure_store(&w.c, &format!("f{f}")).unwrap();
            reg.install(row.view(vec![seg]));
        }
        let names: Vec<String> = (0..FEEDS).map(|f| format!("f{f}")).collect();
        // Looks up every name in order, in every feed.
        let job = || {
            let feeds: Vec<FeedRun<'_>> = names.iter().map(|n| (n.as_str(), HEAD)).collect();
            let mut ordered = OrderedEntries::open(reg.clone(), &feeds, true).unwrap();
            let mut found = 0u64;
            for i in 0..3000u64 {
                let key = reverse_dotted(&format!("n{i:05}.example"));
                ordered
                    .at_key(&key, false, &mut |_, _| {
                        found += 1;
                        ControlFlow::Continue(())
                    })
                    .unwrap();
                assert!(gate.filter_bytes() <= CAP);
            }
            found
        };
        mem.count_only(&[Op::Read]);
        let before = mem.calls();
        let found = job();
        let alone = mem.calls() - before;
        assert_eq!(found, (2..FEEDS + 2).map(|n| 3000u64.div_ceil(n)).sum::<u64>());
        assert!(gate.filter_bytes() > 0);

        let before = mem.calls();
        std::thread::scope(|s| {
            let jobs: Vec<_> = (0..JOBS).map(|_| s.spawn(job)).collect();
            for j in jobs {
                assert_eq!(j.join().unwrap(), found);
            }
        });
        let reads = mem.calls() - before;
        assert!(
            reads <= JOBS * alone,
            "{reads} reads for {JOBS} jobs, {alone} for one alone"
        );
    }

    #[test]
    fn ordered_entries_weak_filters_release_under_gate_make_room() {
        use crate::store::record::tests::name;
        use crate::store::segment::Gate;
        use crate::store::segment::tests::write;

        let w = World::new();
        let (fs, _m) = mem();
        // Room for one of the two one-block filters.
        let gate = Gate::new(64 + 5, 64);
        let reg = Registry::new(fs.clone(), Path::new("/d"));

        let r1 = name(1, "one.example", 1);
        let r2 = name(2, "two.example", 1);
        write(&fs, "/d/staging/wf1.seg", vec![r1.clone()]);
        write(&fs, "/d/staging/wf2.seg", vec![r2.clone()]);
        let seg1 = Segment::open_with(&fs, Path::new("/d/staging/wf1.seg"), None, Some(&gate)).unwrap();
        let seg2 = Segment::open_with(&fs, Path::new("/d/staging/wf2.seg"), None, Some(&gate)).unwrap();
        let row1 = control::ensure_store(&w.c, "f1").unwrap();
        reg.install(row1.view(vec![seg1]));

        let mut ordered = OrderedEntries::open(reg, &[("f1", HEAD)], true).unwrap();
        // Trigger filter load and Weak<Filter> caching inside `ordered`.
        let mut hits = 0usize;
        ordered
            .at_key(&r1.key, false, &mut |_, _| {
                hits += 1;
                ControlFlow::Continue(())
            })
            .unwrap();
        assert_eq!(hits, 1);
        assert_eq!(ordered.live_weak_filters(), 1);

        // Reading `seg2` alone for long makes `seg1`'s filter idle, and `make_room` drops it;
        // because `OrderedEntries` only holds `Weak<Filter>`, it pins zero bytes and
        // `live_weak_filters()` drops to 0.
        assert!((0..1_000_000).any(|_| seg2.filter().unwrap().is_some()));
        assert_eq!(
            ordered.live_weak_filters(),
            0,
            "OrderedEntries must not strongly pin evicted filters"
        );

        // Subsequent lookups still succeed, without a filter.
        let mut hits2 = 0usize;
        ordered
            .at_key(&r1.key, false, &mut |_, _| {
                hits2 += 1;
                ControlFlow::Continue(())
            })
            .unwrap();
        assert_eq!(hits2, 1);
    }

    #[test]
    fn range_heap_recovers_after_mid_call_io_error() {
        use crate::store::fs::{Fault, Op};
        use crate::store::record::tests::name;
        use crate::store::segment::tests::write;

        let w = World::new();
        let (fs, mem) = mem();
        let reg = Registry::new(fs.clone(), Path::new("/d"));
        let recs: Vec<Rec> = (0..3000u64)
            .map(|i| name(i + 1, &format!("k{i:04}-padding-host.sub.example"), 1))
            .collect();
        write(&fs, "/d/staging/rh.seg", recs);
        let seg = Segment::open(&fs, Path::new("/d/staging/rh.seg"), None).unwrap();
        let row = control::ensure_store(&w.c, "f").unwrap();
        reg.install(row.view(vec![seg]));

        let mut ordered = OrderedEntries::open(reg, &[("f", HEAD)], true).unwrap();
        // First query initializes the RangeHeap and reads the first 5 keys (in block 0).
        let first = ordered.keys_between("example.sub.", "example.sub/", 5).unwrap();
        assert_eq!(first.len(), 5);

        // Inject a transient I/O error when seeking into a later unread block.
        mem.count_only(&[Op::Read]);
        mem.fail_at(0, Fault::Error);
        let err = ordered.keys_between("example.sub.k2000-padding-host", "example.sub/", 200);
        mem.heal();
        assert!(err.is_err(), "expected injected transient read error");

        // After healing, `OrderedEntries` must have discarded the half-mutated RangeHeap and
        // return exact complete results on retry.
        let retry = ordered
            .keys_between("example.sub.k2000-padding-host", "example.sub/", 200)
            .unwrap();
        assert_eq!(retry.len(), 200);
        assert_eq!(retry[0], "example.sub.k2001-padding-host");
        assert_eq!(retry[199], "example.sub.k2200-padding-host");
    }

    #[test]
    fn numeric_subtree_hi_and_lazy_addr_cache() {
        use crate::store::fs::{Fault, Op};
        use crate::store::record::tests::name;
        use crate::store::segment::tests::write;

        for ok in ["0/", "4/", "4.3/", "4.3.2/", "255.0.1/", "10.0/"] {
            assert!(is_numeric_subtree_hi(ok), "expected numeric prefix: {ok}");
        }
        for bad in [
            "",
            "/",
            "4.3",
            "0.0.0.10/",
            "4.3.2.1/",
            "04.3/",
            "256.3/",
            "+4/",
            "4./",
            ".4/",
            "4..3/",
            "com.example/",
        ] {
            assert!(!is_numeric_subtree_hi(bad), "expected non-numeric prefix: {bad}");
        }

        // Verify compact `u32` LEX_RANK encoding matches ASCII reversed-IPv4 ordering exactly.
        let sample_octs: [u8; 13] = [0, 1, 2, 9, 10, 11, 19, 20, 99, 100, 101, 199, 255];
        let mut pairs: Vec<(u32, String)> = Vec::new();
        for &a in &sample_octs {
            for &b in &sample_octs {
                let ip = std::net::Ipv4Addr::new(10, 0, a, b);
                let code = encode_rev_ipv4(ip);
                let mut stack = [0u8; 16];
                let formatted = format_rev_ipv4_stack(code, &mut stack).to_owned();
                let want = reverse_dotted(&ip.to_string());
                assert_eq!(formatted, want);
                pairs.push((code, want));
            }
        }
        let mut by_code = pairs.clone();
        by_code.sort_by_key(|(c, _)| *c);
        let mut by_text = pairs;
        by_text.sort_by(|(_, a), (_, b)| a.cmp(b));
        assert_eq!(
            by_code, by_text,
            "u32 LEX_RANK order must match reversed ASCII order"
        );

        let w = World::new();
        let (fs, mem) = mem();
        let reg = Registry::new(fs.clone(), Path::new("/d"));

        let mut recs1 = Vec::new();
        let mut recs2 = Vec::new();
        for i in 0..200u64 {
            let ip = format!("10.0.{}.{}", i / 50, i % 50);
            let mut lit = name(i + 1, &ip, 1);
            lit.key = ip.clone();
            lit.rule_type = RuleType::Ip;
            lit.kind = Kind::IpLiteral;
            lit.addr = picket_rules::ip::IpRange::parse(&ip).map(|r| (r.first_bytes(), r.last_bytes()));
            if i % 2 == 0 {
                recs1.push(lit.clone());
                if i == 198 {
                    // Duplicate code (different rule identity) arriving at the end of `f1` so
                    // exact-cap tests exercise duplicate handling after reaching capacity.
                    for dup in 0..4u64 {
                        let mut d = lit.clone();
                        d.id = 1000 + dup;
                        d.flags = u16::try_from(dup + 2).unwrap();
                        recs1.push(d);
                    }
                }
            } else {
                recs2.push(lit.clone());
                if i == 199 {
                    for dup in 0..4u64 {
                        let mut d = lit.clone();
                        d.id = 2000 + dup;
                        d.flags = u16::try_from(dup + 2).unwrap();
                        recs2.push(d);
                    }
                }
            }
        }
        write(&fs, "/d/staging/num1.seg", recs1);
        write(&fs, "/d/staging/num2.seg", recs2);
        let seg1 = Segment::open(&fs, Path::new("/d/staging/num1.seg"), None).unwrap();
        let seg2 = Segment::open(&fs, Path::new("/d/staging/num2.seg"), None).unwrap();
        let row1 = control::ensure_store(&w.c, "f1").unwrap();
        let row2 = control::ensure_store(&w.c, "f2").unwrap();
        reg.install(row1.view(vec![seg1]));
        reg.install(row2.view(vec![seg2]));

        // `SegEntries::keys_between` and `SqlEntries::keys_between` both return DNS-only (empty here).
        let seg_src = SegEntries::new(&w.c, reg.clone());
        let sql_src = SqlEntries::new(&w.c);
        assert!(
            seg_src
                .keys_between(&[("f1", HEAD), ("f2", HEAD)], "1.", "1/", 10)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            seg_src
                .keys_between(&[("f1", HEAD), ("f2", HEAD)], "1.", "1/", 10)
                .unwrap(),
            sql_src
                .keys_between(&[("f1", HEAD), ("f2", HEAD)], "1.", "1/", 10)
                .unwrap()
        );

        let mut ordered = OrderedEntries::open(reg.clone(), &[("f1", HEAD), ("f2", HEAD)], true).unwrap();
        let all_mask = [true, true];
        let only_f1 = [true, false];

        // Plain `keys_between` and `keys_between_filtered(_, None, ..)` are strictly DNS-only.
        assert!(ordered.keys_between("1.", "1/", 10).unwrap().is_empty());
        assert!(
            ordered
                .keys_between_filtered(&all_mask, None, "1.", "1/", 10)
                .unwrap()
                .is_empty()
        );
        assert!(ordered.numeric_addr.is_empty());

        // 4-octet queries must NOT populate `numeric_addr` or scan `Sect::Addr`.
        assert!(
            ordered
                .keys_between_filtered(&all_mask, Some(&all_mask), "0.0.0.10.", "0.0.0.10/", 10)
                .unwrap()
                .is_empty()
        );
        assert!(ordered.numeric_addr.is_empty());

        // Transient I/O error during the first 1..=3-octet scan must not poison the cache.
        mem.count_only(&[Op::Read]);
        mem.fail_at(0, Fault::Error);
        assert!(
            ordered
                .keys_between_filtered(&all_mask, Some(&all_mask), "0.0.10.", "0.0.10/", 5)
                .is_err()
        );
        mem.heal();
        assert!(ordered.numeric_addr.is_empty());

        // First successful 1..=3-octet query populates `numeric_addr` across both feeds and
        // merges top-`limit` keys cleanly across feeds.
        let q1 = ordered
            .keys_between_filtered(&all_mask, Some(&all_mask), "1.", "1/", 3)
            .unwrap();
        assert_eq!(q1, vec!["1.0.0.10", "1.1.0.10", "1.2.0.10"]);
        assert_eq!(ordered.numeric_addr.len(), 2);

        // Subsequent 1..=3-octet queries hit the lazy cache with zero `Sect::Addr` disk reads
        // (verified by failing every read while querying cached numeric subtrees).
        mem.count_only(&[Op::Read]);
        mem.fail_at(0, Fault::Error);
        let q2 = ordered
            .keys_between_filtered(&all_mask, Some(&all_mask), "2.", "2/", 2)
            .unwrap();
        let q3 = ordered
            .keys_between_filtered(&all_mask, Some(&all_mask), "2.1.0.10", "2/", 10)
            .unwrap();
        let q_f1 = ordered
            .keys_between_filtered(&only_f1, Some(&only_f1), "2.", "2/", 10)
            .unwrap();
        mem.heal();
        assert_eq!(q2, vec!["2.0.0.10", "2.1.0.10"]);
        assert_eq!(q3, vec!["2.2.0.10", "2.3.0.10"]);
        assert_eq!(q_f1, vec!["2.0.0.10", "2.1.0.10", "2.2.0.10", "2.3.0.10"]);

        // Bounded RAM spill: with cap = 10 against 200 IPs, feeds exceed the in-memory cap,
        // build a flat staging file via resumable `prepare_numeric_step`, hold 0 entries in RAM,
        // answer subsequent queries with ZERO segment block reads, and unlink staging on drop.
        let mut capped = OrderedEntries::open(reg.clone(), &[("f1", HEAD), ("f2", HEAD)], true).unwrap();
        capped.set_numeric_addr_cap(10);
        let mut prep_steps = 0usize;
        while !capped.prepare_numeric_step(&all_mask, 25).unwrap() {
            prep_steps += 1;
            assert!(prep_steps < 100, "resumable prepare_numeric_step must converge");
        }
        assert!(
            prep_steps >= 4,
            "tiny budget must yield multiple steps while spilling"
        );
        assert_eq!(
            capped.numeric_addr_count, 0,
            "spilled feeds must hold 0 entries in RAM"
        );
        assert!(
            capped.numeric_addr.len() == 2
                && capped
                    .numeric_addr
                    .values()
                    .all(|e| matches!(e, NumericAddrEntry::Spilled(_))),
            "over-cap feeds must transition to flat spilled staging files"
        );
        let spilled_files: Vec<_> = mem
            .files()
            .into_iter()
            .filter(|p| p.to_string_lossy().contains("numaddr-flat-"))
            .collect();
        assert_eq!(spilled_files.len(), 2);
        let one = capped
            .keys_between_filtered(&all_mask, Some(&all_mask), "1.", "1/", 1)
            .unwrap();
        let paged = capped
            .keys_between_filtered(&all_mask, Some(&all_mask), "1.0.0.10", "1/", 2)
            .unwrap();
        assert_eq!(one, vec!["1.0.0.10"]);
        assert_eq!(paged, vec!["1.1.0.10", "1.2.0.10"]);
        drop(capped);
        let spilled_left: Vec<_> = mem
            .files()
            .into_iter()
            .filter(|p| p.to_string_lossy().contains("numaddr-"))
            .collect();
        assert!(
            spilled_left.is_empty(),
            "dropping OrderedEntries must unlink all spilled numeric index files, found {spilled_left:?}"
        );

        // Exact-cap with repeated duplicates must stay `Cached` (never spill) and cap=0 with
        // tiny budget=7 must match the cached answers across multiple resumable steps.
        let mut exact = OrderedEntries::open(reg.clone(), &[("f1", HEAD), ("f2", HEAD)], true).unwrap();
        exact.set_numeric_addr_cap(200);
        let mut exact_steps = 0usize;
        while !exact.prepare_numeric_step(&all_mask, 7).unwrap() {
            exact_steps += 1;
            assert!(exact_steps < 500, "exact-cap preparation must converge");
        }
        assert_eq!(exact.numeric_addr_count, 200);
        assert!(
            exact
                .numeric_addr
                .values()
                .all(|e| matches!(e, NumericAddrEntry::Cached(_))),
            "feeds at exact cap must remain cached without spilling"
        );

        let mut zero_cap = OrderedEntries::open(reg, &[("f1", HEAD), ("f2", HEAD)], true).unwrap();
        zero_cap.set_numeric_addr_cap(0);
        let mut steps = 0usize;
        while !zero_cap.prepare_numeric_step(&all_mask, 7).unwrap() {
            steps += 1;
            assert!(steps < 500, "cap=0 tiny-budget preparation must converge");
        }
        assert!(
            steps >= 20,
            "tiny budget must slice cap=0 build into many bounded steps"
        );
        assert_eq!(zero_cap.numeric_addr_count, 0);
        assert_eq!(
            zero_cap
                .keys_between_filtered(&all_mask, Some(&all_mask), "1.", "1/", 10)
                .unwrap(),
            exact
                .keys_between_filtered(&all_mask, Some(&all_mask), "1.", "1/", 10)
                .unwrap()
        );
        drop(zero_cap);
        assert!(
            mem.files()
                .into_iter()
                .all(|p| !p.to_string_lossy().contains("numaddr-")),
            "dropping zero-cap reader must unlink all spilled files"
        );
    }

    type TruthRow = (String, bool, u64, Option<u64>);

    fn random_feed_record(rng: &mut Rng, id: u64, first_run: u64) -> (Rec, TruthRow) {
        use crate::store::record::tests::name;

        let removed = rng.next().is_multiple_of(4).then_some(first_run + 1);
        if rng.next().is_multiple_of(5) {
            let ip = format!(
                "{}.{}.{}.{}",
                1 + (rng.next() % 4),
                rng.next() % 4,
                rng.next() % 4,
                1 + (rng.next() % 3)
            );
            let mut lit = name(id, &ip, first_run);
            lit.key = ip.clone();
            lit.rule_type = RuleType::Ip;
            lit.kind = Kind::IpLiteral;
            lit.addr = IpRange::parse(&ip).map(|r| (r.first_bytes(), r.last_bytes()));
            lit.removed = removed.map(at_run);
            return (lit, (reverse_dotted(&ip), true, first_run, removed));
        }
        let prefix = match rng.next() % 5 {
            0 => "com.ads",
            1 => "com.ads-click",
            2 => "com.ads_track",
            3 => "1.2",
            _ => "org.example",
        };
        let rev_key = format!("{prefix}.k{}", rng.next() % 8);
        let mut rec = name(id, "placeholder.invalid", first_run);
        rec.key = rev_key.clone();
        rec.removed = removed.map(at_run);
        (rec, (rev_key, false, first_run, removed))
    }

    fn build_random_feed_store(
        rng: &mut Rng,
        seed: u64,
        n_feeds: usize,
    ) -> (Arc<Registry>, Vec<String>, Vec<Vec<TruthRow>>) {
        use crate::store::segment::tests::write;

        let w = World::new();
        let (fs, _mem) = mem();
        let reg = Registry::new(fs.clone(), Path::new("/d"));
        let mut feed_names = Vec::with_capacity(n_feeds);
        let mut truth: Vec<Vec<TruthRow>> = Vec::with_capacity(n_feeds);
        let mut next_id = 1u64;

        for f in 0..n_feeds {
            let fname = format!("rf{f}");
            let mut segs = Vec::new();
            let mut ftruth = Vec::new();
            for s in 0..2usize {
                let run_id = (s + 1) as u64;
                let mut recs = Vec::with_capacity(18);
                for _ in 0..18 {
                    let (rec, row) = random_feed_record(rng, next_id, run_id);
                    next_id += 1;
                    ftruth.push(row);
                    recs.push(rec);
                }
                let path = format!("/d/staging/rand-{seed}-f{f}-s{s}.seg");
                write(&fs, &path, recs);
                segs.push(Segment::open(&fs, Path::new(&path), None).unwrap());
            }
            let row = control::ensure_store(&w.c, &fname).unwrap();
            let mut view = row.view(segs);
            view.first_run = 1;
            view.head_run = 3;
            reg.install(view);
            feed_names.push(fname);
            truth.push(ftruth);
        }
        (reg, feed_names, truth)
    }

    fn truth_row_live(run: i64, first: u64, rem: Option<u64>) -> bool {
        if run == HEAD {
            return rem.is_none();
        }
        let r = run as u64;
        first <= r && rem.is_none_or(|rm| r < rm)
    }

    fn oracle_keys_between(
        truth: &[Vec<TruthRow>],
        runs: &[i64],
        dns_mask: &[bool],
        ip_mask: Option<&[bool]>,
        after: &str,
        hi: &str,
        limit: usize,
    ) -> Vec<String> {
        let mut set = BTreeSet::new();
        let allow_ip = ip_mask.is_some() && is_numeric_subtree_hi(hi);
        for (i, entries) in truth.iter().enumerate() {
            let run = runs[i];
            let want_ip = allow_ip && ip_mask.is_some_and(|m| m[i]);
            let want_dns = dns_mask[i];
            for (k, is_ip, first, rem) in entries {
                let included = if *is_ip { want_ip } else { want_dns };
                if included && truth_row_live(run, *first, *rem) && k.as_str() > after && k.as_str() < hi {
                    set.insert(k.clone());
                }
            }
        }
        set.into_iter().take(limit).collect()
    }

    #[test]
    fn ordered_entries_randomized_vs_bruteforce() {
        let queries = [
            ("com.ads.", "com.ads/", 2),
            ("com.ads-click.", "com.ads-click/", 3),
            ("com.ads_track.", "com.ads_track/", 2),
            ("1.", "1/", 3),
            ("1.2.", "1.2/", 2),
            ("org.example.", "org.example/", 1),
            ("com.ads.k2", "com.ads/", 5),
        ];

        for seed in 1..=25u64 {
            let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            let n_feeds = 2 + (rng.next() as usize % 3);
            let (reg, feed_names, truth) = build_random_feed_store(&mut rng, seed, n_feeds);
            let runs: Vec<i64> = (0..n_feeds)
                .map(|i| match (seed as usize + i) % 3 {
                    0 => HEAD,
                    1 => 1,
                    _ => 2,
                })
                .collect();
            let pairs: Vec<(&str, i64)> = feed_names
                .iter()
                .zip(&runs)
                .map(|(f, &r)| (f.as_str(), r))
                .collect();
            let mut ordered = OrderedEntries::open(reg, &pairs, true).unwrap();

            let all_true = vec![true; n_feeds];
            let alt_dns: Vec<bool> = (0..n_feeds).map(|i| i % 2 == 0).collect();
            let alt_ip: Vec<bool> = (0..n_feeds).map(|i| i % 2 == 1).collect();

            for (after, hi, limit) in queries {
                let got_dns = ordered.keys_between(after, hi, limit).unwrap();
                let want_dns = oracle_keys_between(&truth, &runs, &all_true, None, after, hi, limit);
                assert_eq!(got_dns, want_dns, "seed={seed} dns ({after},{hi})");

                let got_both = ordered
                    .keys_between_filtered(&alt_dns, Some(&alt_ip), after, hi, limit)
                    .unwrap();
                let want_both = oracle_keys_between(&truth, &runs, &alt_dns, Some(&alt_ip), after, hi, limit);
                assert_eq!(got_both, want_both, "seed={seed} filtered ({after},{hi})");
            }
        }
    }

    #[test]
    fn order_stream_resumable_merge_over_64_runs_and_draining_health_check() {
        use crate::store::record::tests::name;
        use crate::store::segment::tests::write;

        let w = World::new();
        let (fs, mem) = mem();
        let reg = Registry::new(fs.clone(), Path::new("/d"));

        // Large enough records (~5 MiB total > 64 * 64 KiB FRAME) so a 1-byte budget spills >64
        // runs in `OrderStream`.
        let pad = "x".repeat(2000);
        let mut recs = Vec::new();
        for i in 0..2400u64 {
            let mut r = name(i + 1, &format!("h{i:04}.example"), 1);
            r.value_json = format!("{{\"pad\":\"{pad}\"}}");
            r.line_no = Some(2400 - i);
            recs.push(r);
        }
        write(&fs, "/d/staging/big-ord.seg", recs);
        let seg = Segment::open(&fs, Path::new("/d/staging/big-ord.seg"), None).unwrap();
        let row = control::ensure_store(&w.c, "big").unwrap();
        let dir = row.dir;
        reg.install(row.view(vec![seg]));

        // 1. Mid-merge cancellation cleans up all staging files cleanly.
        let mut cancel_stream = OrderStream::open_with_budget(reg.clone(), "big", HEAD, 1, true)
            .unwrap()
            .unwrap();
        let mut merge_steps = 0usize;
        loop {
            let budget = if matches!(cancel_stream.state, OrderState::Merging(_)) {
                5
            } else {
                10_000
            };
            match cancel_stream.step(budget, 100).unwrap() {
                OrderStep::Scanning => {
                    if matches!(cancel_stream.state, OrderState::Merging(_)) {
                        merge_steps += 1;
                        if merge_steps == 3 {
                            break;
                        }
                    }
                }
                OrderStep::Rows { .. } => panic!("expected resumable Merging yields before Draining"),
            }
        }
        assert_eq!(merge_steps, 3, "must yield multiple times during >64-run merge");
        drop(cancel_stream);
        let staging_left: Vec<_> = mem
            .files()
            .into_iter()
            .filter(|p| p.to_string_lossy().contains("/order-"))
            .collect();
        assert!(
            staging_left.is_empty(),
            "dropping OrderStream mid-merge must leave zero staging files, found {staging_left:?}"
        );

        // 2. Marking store damaged while Draining fails the next step cleanly.
        let mut drain_stream = OrderStream::open_with_budget(reg.clone(), "big", HEAD, 1 << 20, true)
            .unwrap()
            .unwrap();
        loop {
            match drain_stream.step(10_000, 100).unwrap() {
                OrderStep::Scanning => continue,
                OrderStep::Rows { entries, done } => {
                    assert_eq!(entries.len(), 100);
                    assert!(!done);
                    break;
                }
            }
        }
        reg.mark_damaged(dir, "injected damage during drain");
        assert!(
            drain_stream.step(10_000, 100).is_err(),
            "OrderStream::step must recheck feed health while Draining"
        );
        // Fail-stop: clearing damage must not allow retrying a failed OrderStream.
        reg.clear_damaged(dir);
        assert!(
            drain_stream.step(10_000, 100).is_err(),
            "failed OrderStream must stay failed on subsequent steps"
        );
    }

    #[test]
    fn ordered_entries_detects_damage_mark_and_clear_cycle() {
        use crate::store::record::tests::name;
        use crate::store::segment::tests::write;

        let w = World::new();
        let (fs, _mem) = mem();
        let reg = Registry::new(fs.clone(), Path::new("/d"));

        let mut lit = name(1, "1.2.3.4", 1);
        lit.key = "1.2.3.4".into();
        lit.rule_type = RuleType::Ip;
        lit.kind = Kind::IpLiteral;
        lit.addr = IpRange::parse("1.2.3.4").map(|r| (r.first_bytes(), r.last_bytes()));
        write(&fs, "/d/staging/dmg-cycle.seg", vec![lit]);
        let seg = Segment::open(&fs, Path::new("/d/staging/dmg-cycle.seg"), None).unwrap();
        let row = control::ensure_store(&w.c, "dmg").unwrap();
        let dir = row.dir;
        reg.install(row.view(vec![seg]));

        let mut reader = OrderedEntries::open(reg.clone(), &[("dmg", HEAD)], true).unwrap();
        let mask = [true];
        // Populate numeric cache on the pre-repair view.
        assert_eq!(
            reader
                .keys_between_filtered(&mask, Some(&mask), "4.", "4/", 10)
                .unwrap(),
            vec!["4.3.2.1"]
        );
        // Mark damaged AND clear (simulating repair completing before the reader's next call).
        reg.mark_damaged(dir, "corrupt block");
        reg.clear_damaged(dir);
        assert!(
            reader
                .keys_between_filtered(&mask, Some(&mask), "4.", "4/", 10)
                .is_err(),
            "reader must not serve pre-repair cached numeric results after a damage mark+clear cycle"
        );
    }

    #[test]
    fn range_heap_stops_at_limit_and_hi_without_scanning_closed_tail() {
        use crate::store::record::tests::name;
        use crate::store::segment::tests::write;

        let w = World::new();
        let (fs, _mem) = mem();
        let reg = Registry::new(fs.clone(), Path::new("/d"));

        let mut recs = vec![name(1, "a1.alpha.example", 1)];
        // Thousands of closed keys well past `"example.alpha/"` spanning many blocks.
        for i in 0..4000u64 {
            let mut r = name(i + 2, &format!("h{i:04}.zeta.example"), 1);
            r.removed = Some(at_run(2));
            recs.push(r);
        }
        write(&fs, "/d/staging/closed-tail.seg", recs);
        let seg = Segment::open(&fs, Path::new("/d/staging/closed-tail.seg"), None).unwrap();
        let row = control::ensure_store(&w.c, "tail").unwrap();
        reg.install(row.view(vec![seg]));

        let mut reader = OrderedEntries::open(reg, &[("tail", HEAD)], true).unwrap();
        let got = reader
            .keys_between("example.alpha.", "example.alpha/", 1)
            .unwrap();
        assert_eq!(got, vec!["example.alpha.a1"]);
        // A second page query in the same subtree must stop immediately at `hi` without scanning
        // the closed `example.zeta.*` tail; verify the stream is NOT ended yet.
        let empty = reader
            .keys_between("example.alpha.a1", "example.alpha/", 1)
            .unwrap();
        assert!(empty.is_empty());
        assert!(
            !reader.range.as_ref().unwrap().streams[0].ended,
            "RangeHeap must stop at hi instead of scanning closed keys to EOF"
        );
    }

    /// #64: the range heap seeks every feed's stream for its first key, but past the reader's
    /// resident budget a stream waiting in the heap pins no decoded block: one subtree query
    /// over many feeds holds none of theirs once it returns, and the next query reads them
    /// again with the same answers. Within the budget they keep them.
    #[test]
    fn range_heap_streams_waiting_in_the_heap_pin_no_blocks() {
        use crate::store::record::tests::name;
        use crate::store::segment::tests::write;

        let w = World::new();
        let (fs, _mem) = mem();
        let reg = Registry::new(fs.clone(), Path::new("/d"));
        let mut pairs = Vec::new();
        let mut next_id = 1u64;
        for f in 0..40u64 {
            let feed = format!("f{f:02}");
            let mut segs = Vec::new();
            for s in 0..3u64 {
                let recs: Vec<Rec> = (0..300u64)
                    .map(|k| {
                        next_id += 1;
                        name(next_id, &format!("h{k:03}-{f}-{s}.sub.example"), 1)
                    })
                    .collect();
                let path = format!("/d/staging/{feed}-{s}.seg");
                write(&fs, &path, recs);
                segs.push(Segment::open(&fs, Path::new(&path), None).unwrap());
            }
            let row = control::ensure_store(&w.c, &feed).unwrap();
            reg.install(row.view(segs));
            pairs.push(feed);
        }
        let feeds: Vec<FeedRun<'_>> = pairs.iter().map(|f| (f.as_str(), HEAD)).collect();
        let mut reader = OrderedEntries::open(reg, &feeds, true).unwrap();
        // As for a bundle whose blocks are past RESIDENT_BLOCK_BYTES.
        reader.set_resident_block_bytes(0);
        let pinned = |reader: &OrderedEntries| {
            reader
                .range
                .as_ref()
                .unwrap()
                .streams
                .iter()
                .filter(|s| s.keyed.merges.iter().any(Merge::holds_blocks))
                .count()
        };

        let first = reader.keys_between("example.sub.", "example.sub/", 1).unwrap();
        assert_eq!(first, vec!["example.sub.h000-0-0"]);
        assert_eq!(reader.range.as_ref().unwrap().streams.len(), 40);
        assert_eq!(pinned(&reader), 0, "no idle stream keeps a decoded block");

        // Paging on from the parked positions gives what one long query gives.
        let mut paged = first;
        loop {
            let after = paged.last().unwrap().clone();
            let page = reader.keys_between(&after, "example.sub/", 500).unwrap();
            assert_eq!(pinned(&reader), 0);
            if page.is_empty() {
                break;
            }
            paged.extend(page);
        }
        let mut fresh = OrderedEntries::open(reader.reg.clone(), &feeds, true).unwrap();
        let all = fresh
            .keys_between("example.sub.", "example.sub/", 100_000)
            .unwrap();
        assert_eq!(all.len(), 40 * 3 * 300);
        assert_eq!(paged, all);

        // Within the budget (the default, for 120 small segments) nothing is parked.
        let mut kept = OrderedEntries::open(reader.reg.clone(), &feeds, true).unwrap();
        kept.keys_between("example.sub.", "example.sub/", 1).unwrap();
        assert_eq!(pinned(&kept), 40);
    }

    /// #64: a stream kept within the resident budget is charged again as it advances: one that
    /// moves into larger blocks than it was admitted with stops being kept once the total no
    /// longer fits, so the blocks the heap holds between queries stay within the budget.
    #[test]
    fn range_heap_streams_kept_within_the_budget_are_charged_as_they_advance() {
        use crate::store::record::tests::name;
        use crate::store::segment::tests::write;

        let w = World::new();
        let (fs, _mem) = mem();
        let reg = Registry::new(fs.clone(), Path::new("/d"));
        let mut pairs = Vec::new();
        let mut next_id = 1u64;
        for f in 0..6u64 {
            let feed = format!("f{f}");
            // Short records first, then long ones: the later blocks hold more bytes.
            let recs: Vec<Rec> = (0..600u64)
                .map(|k| {
                    next_id += 1;
                    let mut r = name(next_id, &format!("h{k:04}-{f}.sub.example"), 1);
                    if k >= 300 {
                        r.raw = format!("{}{}", r.raw, " ".repeat(900));
                    }
                    r
                })
                .collect();
            let path = format!("/d/staging/{feed}.seg");
            write(&fs, &path, recs);
            let seg = Segment::open(&fs, Path::new(&path), None).unwrap();
            let row = control::ensure_store(&w.c, &feed).unwrap();
            reg.install(row.view(vec![seg]));
            pairs.push(feed);
        }
        let feeds: Vec<FeedRun<'_>> = pairs.iter().map(|f| (f.as_str(), HEAD)).collect();
        let held = |r: &OrderedEntries| -> usize {
            r.range
                .as_ref()
                .unwrap()
                .streams
                .iter()
                .map(|s| s.keyed.block_bytes())
                .sum()
        };
        // What the streams hold once sought: the budget, so every one is admitted.
        let mut probe = OrderedEntries::open(reg.clone(), &feeds, true).unwrap();
        probe.keys_between("example.sub.", "example.sub/", 1).unwrap();
        let budget = held(&probe);
        assert!(budget > 0);

        let mut reader = OrderedEntries::open(reg, &feeds, true).unwrap();
        reader.set_resident_block_bytes(budget);
        let mut after = "example.sub.".to_string();
        let mut grew = false;
        loop {
            let page = reader.keys_between(&after, "example.sub/", 97).unwrap();
            let now = held(&reader);
            assert!(now <= budget, "{now} block bytes held past a budget of {budget}");
            grew |= reader.range.as_ref().unwrap().resident.kept.len() < 6;
            let Some(last) = page.last() else { break };
            after.clone_from(last);
        }
        assert!(
            grew,
            "the streams moved into larger blocks and some stopped being kept"
        );
    }
}
