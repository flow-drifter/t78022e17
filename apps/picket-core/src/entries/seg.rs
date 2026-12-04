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
use std::cmp::Ordering;
use std::ops::ControlFlow;
use std::sync::Arc;

use picket_rules::RuleType;
use rusqlite::{Connection, OptionalExtension};

use super::{
    Added, Cursor, Entry, EntrySource, Error, FeedRun, Ident, KeyCursor, KeyFilter, OrderCursor, Page,
    RawLine, Result, Special,
};
use crate::store::codec::{Reader, put_bytes, put_var};
use crate::store::feed::{FeedView, Registry};
use crate::store::record::{self, Addr, Rec, Sect, feature, kind_code, type_code};
use crate::store::segment::{SeekCache, Segment};
use crate::store::view::{self, Merge};
use crate::store::{self, StoreError};

/// A by-id lookup costs about this many records of a sequential read: below that share of a
/// segment, the entries of a run are fetched by their ids instead of by a pass.
const BY_ID_COST: u64 = 16;

/// [`EntrySource`] over the registry of feed views. The connection answers one question only:
/// which ids a run reserved (`feed_runs`).
pub struct SegEntries<'c> {
    c: &'c Connection,
    reg: Arc<Registry>,
    seeks: RefCell<SeekCache>,
    report_damage: bool,
}

impl<'c> SegEntries<'c> {
    pub fn new(c: &'c Connection, reg: Arc<Registry>) -> SegEntries<'c> {
        SegEntries {
            c,
            reg,
            seeks: RefCell::default(),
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
        if self.report_damage && e.is_damage() && self.reg.found_damage(v, &e.to_string()) {
            tracing::error!(feed = %v.feed_id, error = %e, "a feed store file is damaged; the feed is rebuilt");
        }
        Error::Store(anyhow::Error::new(e).context(format!("the store of feed {}", v.feed_id)))
    }

    fn st<T>(&self, v: &FeedView, r: store::Result<T>) -> Result<T> {
        r.map_err(|e| self.fail(v, e))
    }

    /// The store that answers for `feed` at `run`; `None` when none does (nothing is live).
    fn view(&self, feed: &str, run: i64) -> Result<Option<Arc<FeedView>>> {
        let Some(v) = self.reg.resolve(feed, run) else {
            return Ok(None);
        };
        self.usable(&v, feed, run)?;
        if !v.readable(run) {
            return Err(Error::Unavailable {
                feed: feed.to_string(),
                run,
            });
        }
        Ok(Some(v))
    }

    /// Fails for a damaged store. A live feed's waits for its rebuild. A deleted feed's is not
    /// rebuilt (`feeds::rebuild`): what it held at `run` can no longer be read.
    fn usable(&self, v: &FeedView, feed: &str, run: i64) -> Result<()> {
        if self.reg.is_damaged(v.dir) {
            if v.closed_run.is_some() {
                return Err(Error::Unavailable {
                    feed: feed.to_string(),
                    run,
                });
            }
            return Err(Error::Store(anyhow::anyhow!(
                "the store of feed {} waits for its rebuild",
                v.feed_id
            )));
        }
        Ok(())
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
        e.line_no.unwrap_or(0),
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
        // Several pairs may name one store (a feed at two runs): it is read once.
        let mut read: Vec<(u64, Vec<Rec>)> = Vec::new();
        for (i, (feed, run)) in feeds.iter().enumerate() {
            let Some(v) = self.view(feed, *run)? else {
                continue;
            };
            if !read.iter().any(|(dir, _)| *dir == v.dir) {
                let mut recs = Vec::new();
                self.st(
                    &v,
                    view::at_key_cached(&mut self.seeks.borrow_mut(), &v.segs, key.as_bytes(), &mut recs),
                )?;
                read.push((v.dir, recs));
            }
            let recs = read.iter().find(|(dir, _)| *dir == v.dir).map(|(_, r)| r);
            for r in recs.into_iter().flatten() {
                if v.live(r, *run) && f(i, entry(&v, r.clone(), with_raw)).is_break() {
                    return Ok(());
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
        (feed, run): FeedRun<'_>,
        rule_type: RuleType,
        range: Option<(&str, &str)>,
        filter: KeyFilter,
        cursor: Option<&KeyCursor>,
        limit: usize,
    ) -> Result<Page<KeyCursor>> {
        let Some(v) = self.view(feed, run)? else {
            return Ok(empty());
        };
        let mut entries = Vec::new();
        let mut group: Vec<Rec> = Vec::new();
        // The entries without an address, by (key, id): the sections hold a key's entries
        // together, in the order of their identities, so each key's are put in id order here.
        if cursor.is_none_or(|c| c.ip.is_none()) {
            let mut walk = Keyed::new(&v.segs, rule_type);
            let start = cursor
                .map(|c| c.key.as_str())
                .or(range.map(|(lo, _)| lo))
                .unwrap_or("");
            self.st(&v, walk.seek(start.as_bytes()))?;
            while let Some(key) = self.st(&v, walk.next_key(&mut group, None))? {
                if range.is_some_and(|(_, hi)| key.as_str() >= hi) {
                    break;
                }
                group.retain(|r| r.rule_type == rule_type && r.addr.is_none() && v.live(r, run));
                group.sort_by_key(|r| r.id);
                for r in group.drain(..) {
                    let id = signed(r.id);
                    if cursor.is_some_and(|c| (key.as_str(), id) <= (c.key.as_str(), c.id))
                        || !filter.takes(r.kind, r.flags)
                    {
                        continue;
                    }
                    entries.push(entry(&v, r, false));
                    if entries.len() >= limit {
                        return Ok(Page {
                            entries,
                            next: Some(KeyCursor { ip: None, key, id }),
                        });
                    }
                }
            }
            if rule_type != RuleType::Ip {
                return Ok(Page { entries, next: None });
            }
        }
        // The address rules, by (first address, last address, key, id).
        let after = cursor.and_then(|c| c.ip.map(|ip| (ip, c.key.as_str(), c.id)));
        let mut m = Merge::with_features(&v.segs, Sect::Addr, feature::IP);
        if let Some(((first, _), _, _)) = &after {
            self.st(&v, m.seek(first))?;
        }
        while let Some(head) = self.st(&v, m.pull())? {
            let Some(addr) = head.addr else {
                continue;
            };
            let key = head.key.clone();
            group.clear();
            group.push(head);
            while self
                .st(&v, m.peek())?
                .is_some_and(|r| r.addr == Some(addr) && r.key == key)
            {
                group.extend(self.st(&v, m.pull())?);
            }
            group.retain(|r| r.rule_type == RuleType::Ip && v.live(r, run));
            group.sort_by_key(|r| r.id);
            for r in group.drain(..) {
                let id = signed(r.id);
                if after.is_some_and(|at| (addr, key.as_str(), id) <= at)
                    || !filter.takes(r.kind, r.flags)
                    || range.is_some_and(|(lo, hi)| key.as_str() < lo || key.as_str() >= hi)
                {
                    continue;
                }
                entries.push(entry(&v, r, false));
                if entries.len() >= limit {
                    return Ok(Page {
                        entries,
                        next: Some(KeyCursor {
                            ip: Some(addr),
                            key,
                            id,
                        }),
                    });
                }
            }
        }
        Ok(Page { entries, next: None })
    }

    fn keys_between(
        &self,
        feeds: &[FeedRun<'_>],
        after: &str,
        hi: &str,
        limit: usize,
    ) -> Result<Vec<String>> {
        let mut all: Vec<String> = Vec::new();
        let mut group = Vec::new();
        for (feed, run) in feeds {
            let Some(v) = self.view(feed, *run)? else {
                continue;
            };
            let mut walk = Keyed::new(&v.segs, RuleType::Dns);
            let mut cache = self.seeks.borrow_mut();
            for m in &mut walk.merges {
                self.st(&v, m.seek_cached(&mut cache, after.as_bytes()))?;
            }
            let mut through = after.to_owned();
            let mut found = 0usize;
            while found < limit
                && let Some(key) = self.st(&v, walk.next_key(&mut group, Some(hi)))?
            {
                through.clone_from(&key);
                if key.as_str() <= after {
                    continue;
                }
                if group
                    .iter()
                    .any(|r| r.rule_type == RuleType::Dns && v.live(r, *run))
                {
                    all.push(key);
                    found += 1;
                }
            }
            for m in walk.merges {
                m.save(&mut cache, through.as_bytes());
            }
        }
        all.sort();
        all.dedup();
        all.truncate(limit);
        Ok(all)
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
            Special::Rewrites => (&[Sect::Other, Sect::Addr], feature::REWRITE),
            Special::Entities => (&[Sect::Other, Sect::Addr], feature::ENTITY),
            Special::Exceptions => (&[Sect::Other, Sect::Addr], feature::ALLOW),
            Special::Badfilters => (&[Sect::Other, Sect::Addr], feature::BADFILTER),
            Special::NumericKeys => (&[Sect::Plain, Sect::Other, Sect::Addr], feature::DNS),
            Special::HostMappings => (&[Sect::Other, Sect::Addr], feature::MAPPING),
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
                c.line_no,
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
            let mut m = Merge::new(&v.segs, sect);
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
                line_no: e.line_no.unwrap_or(0),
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
                let mut m = Merge::new(segs, *sect);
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
            let mut m = Merge::new(segs, *sect);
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
        self.st(&v, view::at_key(&v.segs, ident.key.as_bytes(), &mut recs))?;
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
                    "INSERT INTO feed_entries(id, feed_id, rule_type, key, kind, flags, value_json, raw, line_no,
                        first_run, last_seen_run, last_seen_at, first_seen_at, ip_first, ip_last)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10, ?11, ?11, ?12, ?13)",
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
                open: [0; 3],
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
                    s.identities_at(&[((feed, HEAD), ident), (("b", run), ident)])
                        .unwrap(),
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
        // A feed without a store has no entries; that is not an error.
        s.at_key(&[("nope", 4)], "example.h1", false, keep).unwrap();

        w.reg.mark_damaged(view.dir, "a test");
        assert!(matches!(
            s.at_key(&[("a", HEAD)], "example.h1", false, keep),
            Err(Error::Store(_))
        ));
        assert!(matches!(s.raw_of(("a", HEAD), 1), Err(Error::Store(_))));
    }
}
