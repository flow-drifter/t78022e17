//! The entry source over a `feed_entries` table: the statements the readers ran themselves
//! before the seam, unchanged in what they select, with the seam's exact contract (only the
//! named feeds, only live entries, full pages) applied to their rows here.
//!
//! Core keeps its entries in segment files ([`super::seg`]); this source is built for tests
//! only. It is the reference the differential test compares the segment source with, read by
//! read (docs/decisions/0060-entry-source-and-segment-format.md §1), over [`TABLE`], the table
//! `core.db` had before schema version 12.

use std::ops::ControlFlow;

use picket_rules::{Kind, RuleType};
use rusqlite::{Connection, OptionalExtension, params};

use super::{
    Added, Cursor, Entry, EntrySource, Error, FeedRun, Ident, KeyCursor, KeyFilter, OrderCursor, Page,
    RawLine, Result, Special,
};

/// `feed_entries` and its indexes, as schema version 11 had them.
pub(crate) const TABLE: &str = "-- value_json is NOT NULL DEFAULT '' so the partial unique index holds at most one open row per
-- entry (NULLs would compare distinct).
CREATE TABLE feed_entries (
    id INTEGER PRIMARY KEY,
    feed_id TEXT NOT NULL,
    rule_type TEXT NOT NULL,
    key TEXT NOT NULL,
    kind TEXT NOT NULL,
    flags INTEGER NOT NULL DEFAULT 0,
    value_json TEXT NOT NULL DEFAULT '',
    raw TEXT NOT NULL,
    line_no INTEGER,
    place INTEGER NOT NULL DEFAULT 0,
    first_run INTEGER NOT NULL,
    last_seen_run INTEGER NOT NULL,
    removed_run INTEGER,
    last_seen_at TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    dropped_at TEXT,
    ip_first BLOB,
    ip_last BLOB
) STRICT;
CREATE INDEX feed_entries_lookup ON feed_entries(feed_id, rule_type, key);
CREATE UNIQUE INDEX feed_entries_open
    ON feed_entries(feed_id, rule_type, key, kind, flags, value_json) WHERE removed_run IS NULL;
CREATE INDEX feed_entries_key ON feed_entries(key);
-- IP rules only (#149): replay and retro-matching look an address's rules up by
-- `rule_type = 'ip' AND ip_first = ?`, which implies both terms; DNS and browser rows (no address)
-- take no index entry.
CREATE INDEX feed_entries_ip ON feed_entries(ip_first) WHERE rule_type = 'ip' AND ip_first IS NOT NULL;
CREATE INDEX feed_entries_removed ON feed_entries(removed_run) WHERE removed_run IS NOT NULL;
CREATE INDEX feed_entries_first_run ON feed_entries(first_run);
CREATE INDEX feed_entries_dropped ON feed_entries(feed_id, dropped_at)
    WHERE dropped_at IS NOT NULL AND removed_run IS NULL;
CREATE INDEX feed_entries_special ON feed_entries(feed_id, kind) WHERE kind <> 'name';
CREATE INDEX feed_entries_rewrite ON feed_entries(feed_id) WHERE instr(value_json, '\"dnsrewrite\"') > 0;
CREATE INDEX feed_entries_entity ON feed_entries(feed_id) WHERE instr(value_json, '\"denyallow_entities\"') > 0;
CREATE INDEX feed_entries_allow ON feed_entries(feed_id) WHERE (flags & 204) <> 0;
";

/// Columns every entry statement selects, in this order (`raw` follows when asked for).
const COLS: &str = "id, feed_id, rule_type, kind, key, flags, value_json, line_no, first_seen_at, first_run, \
                    removed_run, ip_first, ip_last, place";
/// The replay predicate for one feed (`?2` its run).
const LIVE: &str = "first_run <= ?2 AND (removed_run IS NULL OR removed_run > ?2)";
/// The stored kinds an address rule (or a `$badfilter` targeting one) has.
const IP_KINDS: [&str; 3] = ["ip_literal", "ip_range", "badfilter"];

/// [`EntrySource`] over one connection (or a transaction: it derefs to one).
pub struct SqlEntries<'c> {
    c: &'c Connection,
}

impl<'c> SqlEntries<'c> {
    pub fn new(c: &'c Connection) -> SqlEntries<'c> {
        SqlEntries { c }
    }
}

fn cols(with_raw: bool) -> String {
    if with_raw {
        format!("{COLS}, raw")
    } else {
        COLS.to_string()
    }
}

fn addr(b: Option<Vec<u8>>) -> Option<[u8; 16]> {
    b.and_then(|b| <[u8; 16]>::try_from(b.as_slice()).ok())
}

/// A row of [`COLS`] as an entry; `None` for a row whose rule type, kind or flags are not ones
/// an ingest writes.
fn entry(r: &rusqlite::Row<'_>, with_raw: bool) -> rusqlite::Result<Option<Entry>> {
    let rule_type: String = r.get(2)?;
    let kind: String = r.get(3)?;
    let flags: i64 = r.get(5)?;
    let (Some(rule_type), Some(kind), Ok(flags)) = (
        RuleType::parse(&rule_type),
        Kind::parse(&kind),
        u16::try_from(flags),
    ) else {
        tracing::debug!(
            entry = r.get::<_, i64>(0)?,
            "skipped a stored entry that is not a rule"
        );
        return Ok(None);
    };
    let first = addr(r.get(11)?);
    let last = addr(r.get(12)?);
    Ok(Some(Entry {
        id: r.get(0)?,
        feed: r.get(1)?,
        rule_type,
        kind,
        key: r.get(4)?,
        flags,
        value_json: r.get(6)?,
        line_no: r.get(7)?,
        place: r.get(13)?,
        first_seen_at: r.get(8)?,
        first_run: r.get(9)?,
        removed_run: r.get(10)?,
        ip: first.zip(last),
        raw: if with_raw { Some(r.get(14)?) } else { None },
    }))
}

fn encode(a: i64, b: i64) -> Cursor {
    let mut v = Vec::with_capacity(16);
    v.extend_from_slice(&a.to_le_bytes());
    v.extend_from_slice(&b.to_le_bytes());
    Cursor(v)
}

fn decode(c: &Cursor) -> Result<(i64, i64)> {
    let a = c.0.get(..8).and_then(|b| <[u8; 8]>::try_from(b).ok());
    let b = c.0.get(8..16).and_then(|b| <[u8; 8]>::try_from(b).ok());
    match (a, b) {
        (Some(a), Some(b)) if c.0.len() == 16 => Ok((i64::from_le_bytes(a), i64::from_le_bytes(b))),
        _ => Err(Error::Store(anyhow::anyhow!("a cursor of another entry source"))),
    }
}

/// Calls `f` for each pair of `feeds` the entry is live at; false once `f` broke.
fn offer(feeds: &[FeedRun<'_>], e: &Entry, f: &mut dyn FnMut(usize, Entry) -> ControlFlow<()>) -> bool {
    for (i, (feed, run)) in feeds.iter().enumerate() {
        if *feed == e.feed && e.live_at(*run) && f(i, e.clone()).is_break() {
            return false;
        }
    }
    true
}

impl EntrySource for SqlEntries<'_> {
    fn at_key(
        &self,
        feeds: &[FeedRun<'_>],
        key: &str,
        with_raw: bool,
        f: &mut dyn FnMut(usize, Entry) -> ControlFlow<()>,
    ) -> Result<()> {
        let mut st = self.c.prepare_cached(&format!(
            "SELECT {} FROM feed_entries WHERE key = ?1",
            cols(with_raw)
        ))?;
        let mut rows = st.query([key])?;
        while let Some(r) = rows.next()? {
            if let Some(e) = entry(r, with_raw)?
                && e.rule_type != RuleType::Browser
                && !offer(feeds, &e, f)
            {
                break;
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
        let mut st = self.c.prepare_cached(&format!(
            "SELECT {} FROM feed_entries WHERE rule_type = 'ip' AND ip_first = ?1",
            cols(with_raw)
        ))?;
        let mut rows = st.query([&first[..]])?;
        while let Some(r) = rows.next()? {
            if let Some(e) = entry(r, with_raw)?
                && !offer(feeds, &e, f)
            {
                break;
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
        let mut entries = Vec::new();
        let in_range = |key: &str| range.is_none_or(|(lo, hi)| lo <= key && key < hi);
        // The entries without an address, in (key, id) order. The start: after the cursor, or at
        // the range's low end (an id below every entry's).
        let mut at = match (cursor, range) {
            (Some(c), _) => c.clone(),
            (None, Some((lo, _))) => KeyCursor {
                ip: None,
                key: lo.to_string(),
                id: i64::MIN,
            },
            (None, None) => KeyCursor {
                ip: None,
                key: String::new(),
                id: i64::MIN,
            },
        };
        if at.ip.is_none() {
            // Two statements, so the range's high end is an index bound when there is one.
            // Without a range `?6` is bound and unused.
            let hi = range.map(|(_, hi)| hi);
            let bound = if hi.is_some() { "key < ?6" } else { "?6 IS NULL" };
            let mut st = self.c.prepare_cached(&format!(
                "SELECT {COLS} FROM feed_entries WHERE feed_id = ?1 AND rule_type = ?3 AND (key, id) > (?4, ?5)
                   AND {bound} AND ip_first IS NULL AND {LIVE}
                 ORDER BY key, id LIMIT ?7"
            ))?;
            // A page is full or the last: the statement runs again while the filter left it
            // short.
            loop {
                if entries.len() >= limit {
                    return Ok(Page {
                        entries,
                        next: Some(at),
                    });
                }
                let want = limit - entries.len();
                let mut rows = st.query(params![feed, run, rule_type.as_str(), at.key, at.id, hi, want])?;
                let mut read = 0usize;
                while let Some(r) = rows.next()? {
                    read += 1;
                    at.key = r.get(4)?;
                    at.id = r.get(0)?;
                    if let Some(e) = entry(r, false)?
                        && filter.takes(e.kind, e.flags)
                    {
                        entries.push(e);
                    }
                }
                if read < want {
                    break;
                }
            }
            if rule_type != RuleType::Ip {
                return Ok(Page { entries, next: None });
            }
            // Below every address rule.
            at = KeyCursor {
                ip: Some(([0; 16], [0; 16])),
                key: String::new(),
                id: i64::MIN,
            };
        }
        // The address rules, in (first address, last address, key, id) order.
        let mut st = self.c.prepare_cached(&format!(
            "SELECT {COLS} FROM feed_entries INDEXED BY feed_entries_ip
             WHERE rule_type = 'ip' AND ip_first IS NOT NULL AND feed_id = ?1
               AND (ip_first, ip_last, key, id) > (?3, ?4, ?5, ?6) AND {LIVE}
             ORDER BY ip_first, ip_last, key, id LIMIT ?7"
        ))?;
        while entries.len() < limit {
            let want = limit - entries.len();
            let (first, last) = at.ip.unwrap_or(([0; 16], [0; 16]));
            let mut rows = st.query(params![feed, run, &first[..], &last[..], at.key, at.id, want])?;
            let mut read = 0usize;
            while let Some(r) = rows.next()? {
                read += 1;
                at = KeyCursor {
                    ip: addr(r.get(11)?).zip(addr(r.get(12)?)).or(at.ip),
                    key: r.get(4)?,
                    id: r.get(0)?,
                };
                if let Some(e) = entry(r, false)?
                    && filter.takes(e.kind, e.flags)
                    && in_range(&e.key)
                {
                    entries.push(e);
                }
            }
            if read < want {
                return Ok(Page { entries, next: None });
            }
        }
        Ok(Page {
            entries,
            next: Some(at),
        })
    }

    fn keys_between(
        &self,
        feeds: &[FeedRun<'_>],
        after: &str,
        hi: &str,
        limit: usize,
    ) -> Result<Vec<String>> {
        let mut st = self.c.prepare_cached(&format!(
            "SELECT DISTINCT key FROM feed_entries WHERE feed_id = ?1 AND rule_type = 'dns'
               AND key > ?3 AND key < ?4 AND {LIVE} ORDER BY key LIMIT ?5"
        ))?;
        let mut all: Vec<String> = Vec::new();
        for (feed, run) in feeds {
            let mut rows = st.query(params![feed, run, after, hi, limit])?;
            while let Some(r) = rows.next()? {
                all.push(r.get(0)?);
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
        let cond = match sel {
            Special::Patterns => {
                "kind <> 'name' AND feed_id = ?1 AND kind IN ('pattern', 'regex', 'badfilter')"
            }
            Special::IpRules => {
                "kind <> 'name' AND feed_id = ?1 AND kind IN ('ip_literal', 'ip_range', 'badfilter')"
            }
            Special::Rewrites => "instr(value_json, '\"dnsrewrite\"') > 0 AND feed_id = ?1",
            Special::Entities => "instr(value_json, '\"denyallow_entities\"') > 0 AND feed_id = ?1",
            Special::Exceptions => "(flags & 204) <> 0 AND feed_id = ?1",
            Special::Badfilters => "kind <> 'name' AND feed_id = ?1 AND kind = 'badfilter'",
            Special::NumericKeys => "feed_id = ?1 AND rule_type = 'dns' AND key >= '0' AND key < ':'",
            Special::HostMappings => "kind <> 'name' AND feed_id = ?1 AND kind = 'host_mapping'",
            Special::Conditions => "length(value_json) > 2 AND feed_id = ?1",
        };
        let mut st = self.c.prepare_cached(&format!(
            "SELECT {COLS} FROM feed_entries WHERE {cond} AND {LIVE}"
        ))?;
        let mut rows = st.query(params![feed, run])?;
        while let Some(r) = rows.next()? {
            if let Some(e) = entry(r, false)?
                && sel.takes(&e)
                && f(e).is_break()
            {
                break;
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
        // The cursor: which of the stored kinds, and the last id read of it.
        let (mut kind, mut id) = match cursor {
            Some(c) => decode(c)?,
            None => (0, -1),
        };
        let mut st = self.c.prepare_cached(&format!(
            "SELECT {COLS} FROM feed_entries WHERE kind <> 'name' AND feed_id = ?1 AND kind = ?3 AND id > ?4
               AND {LIVE} ORDER BY id LIMIT ?5"
        ))?;
        let mut entries = Vec::new();
        while entries.len() < limit {
            let Some(k) = usize::try_from(kind).ok().and_then(|i| IP_KINDS.get(i)) else {
                return Ok(Page { entries, next: None });
            };
            let want = limit - entries.len();
            let mut rows = st.query(params![feed, run, k, id, want])?;
            let mut read = 0usize;
            while let Some(r) = rows.next()? {
                read += 1;
                id = r.get(0)?;
                if let Some(e) = entry(r, false)?
                    && Special::IpRules.takes(&e)
                {
                    entries.push(e);
                }
            }
            if read < want {
                kind += 1;
                id = -1;
            }
        }
        Ok(Page {
            entries,
            next: Some(encode(kind, id)),
        })
    }

    fn order_page(
        &self,
        (feed, run): FeedRun<'_>,
        cursor: Option<&OrderCursor>,
        limit: usize,
    ) -> Result<Page<OrderCursor>> {
        let mut st = self.c.prepare_cached(&format!(
            "SELECT {COLS} FROM feed_entries WHERE feed_id = ?1 AND {LIVE}
               AND (place, rule_type, kind, key, flags, value_json, id) > (?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ORDER BY place, rule_type, kind, key, flags, value_json, id LIMIT ?10"
        ))?;
        let mut at = cursor.cloned().unwrap_or(OrderCursor {
            place: i64::MIN,
            rule_type: String::new(),
            kind: String::new(),
            key: String::new(),
            flags: i64::MIN,
            value_json: String::new(),
            id: i64::MIN,
        });
        let mut entries = Vec::new();
        while entries.len() < limit {
            let want = limit - entries.len();
            let mut rows = st.query(params![
                feed,
                run,
                at.place,
                at.rule_type,
                at.kind,
                at.key,
                at.flags,
                at.value_json,
                at.id,
                want
            ])?;
            let mut read = 0usize;
            while let Some(r) = rows.next()? {
                read += 1;
                at = OrderCursor {
                    place: r.get(13)?,
                    rule_type: r.get(2)?,
                    kind: r.get(3)?,
                    key: r.get(4)?,
                    flags: r.get(5)?,
                    value_json: r.get(6)?,
                    id: r.get(0)?,
                };
                if let Some(e) = entry(r, false)? {
                    entries.push(e);
                }
            }
            if read < want {
                return Ok(Page { entries, next: None });
            }
        }
        Ok(Page {
            entries,
            next: Some(at),
        })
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
        let col = if by_removed { "removed_run" } else { "first_run" };
        let extra = if by_removed {
            "removed_run IS NOT NULL AND "
        } else {
            ""
        };
        let mut st = self.c.prepare_cached(&format!(
            "SELECT {COLS}, {col} FROM feed_entries
             WHERE {extra}{col} > ?2 AND {col} <= ?3 AND ({col}, id) > (?4, ?5) AND feed_id = ?1
             ORDER BY {col}, id LIMIT ?6"
        ))?;
        let mut at = match cursor {
            Some(c) => decode(c)?,
            None => (i64::MIN, i64::MIN),
        };
        let mut entries = Vec::new();
        while entries.len() < limit {
            let want = limit - entries.len();
            let mut rows = st.query(params![feed, from, to, at.0, at.1, want])?;
            let mut read = 0usize;
            while let Some(r) = rows.next()? {
                read += 1;
                at = (r.get(14)?, r.get(0)?);
                if let Some(e) = entry(r, false)? {
                    entries.push(e);
                }
            }
            if read < want {
                return Ok(Page { entries, next: None });
            }
        }
        Ok(Page {
            entries,
            next: Some(encode(at.0, at.1)),
        })
    }

    fn added_by(
        &self,
        feed: &str,
        run: i64,
        sel: Added,
        with_raw: bool,
        f: &mut dyn FnMut(Entry) -> ControlFlow<()>,
    ) -> Result<()> {
        let cond = match sel {
            Added::Any => "rule_type IN ('dns', 'ip')",
            Added::Keys => "rule_type = 'dns' AND kind NOT IN ('pattern', 'regex')",
            Added::Addresses => "rule_type = 'ip' AND ip_first IS NOT NULL",
            Added::Patterns => "kind IN ('pattern', 'regex') AND rule_type IN ('dns', 'ip')",
        };
        let mut st = self.c.prepare_cached(&format!(
            "SELECT {} FROM feed_entries WHERE first_run = ?1 AND feed_id = ?2 AND {cond}",
            cols(with_raw)
        ))?;
        let mut rows = st.query(params![run, feed])?;
        while let Some(r) = rows.next()? {
            if let Some(e) = entry(r, with_raw)?
                && sel.takes(&e)
                && f(e).is_break()
            {
                break;
            }
        }
        Ok(())
    }

    fn identity_at(&self, (feed, run): FeedRun<'_>, ident: &Ident<'_>) -> Result<Option<RawLine>> {
        let mut st = self.c.prepare_cached(&format!(
            "SELECT raw, line_no FROM feed_entries WHERE feed_id = ?1 AND rule_type = ?3 AND key = ?4 AND kind = ?5
               AND flags = ?6 AND value_json = ?7 AND {LIVE} LIMIT 1"
        ))?;
        Ok(st
            .query_row(
                params![
                    feed,
                    run,
                    ident.rule_type,
                    ident.key,
                    ident.kind,
                    i64::from(ident.flags),
                    ident.value_json
                ],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
    }

    fn raw_of(&self, (feed, _run): FeedRun<'_>, id: i64) -> Result<Option<RawLine>> {
        // Ids are never reused, so the row with this id is the entry whichever feed of that id
        // the run names.
        let mut st = self
            .c
            .prepare_cached("SELECT raw, line_no, feed_id FROM feed_entries WHERE id = ?1")?;
        let row: Option<(String, Option<i64>, String)> = st
            .query_row([id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()?;
        Ok(row
            .filter(|(_, _, f)| f == feed)
            .map(|(raw, line, _)| (raw, line)))
    }
}

#[cfg(test)]
mod tests {
    use picket_rules::ip::IpRange;

    use super::*;
    use crate::db::DbOptions;
    use crate::db::schema::{CORE, create_fresh};
    use crate::entries::HEAD;

    fn db() -> (tempfile::TempDir, Connection) {
        let d = tempfile::tempdir().unwrap();
        let opts = DbOptions::core(d.path());
        create_fresh(&opts, &CORE).unwrap();
        let c = Connection::open(&opts.path).unwrap();
        c.execute_batch(TABLE).unwrap();
        (d, c)
    }

    /// Inserts an open entry; an `ip` entry of an address kind gets the address its key parses
    /// to, as an ingest gives it.
    fn add(c: &Connection, feed: &str, rule_type: &str, kind: &str, key: &str) -> i64 {
        let ip = matches!(kind, "ip_literal" | "ip_range")
            .then(|| IpRange::parse(key).unwrap())
            .map(|r| (r.first_bytes().to_vec(), r.last_bytes().to_vec()));
        c.execute(
            "INSERT INTO feed_entries(feed_id, rule_type, key, kind, flags, value_json, raw, first_run, last_seen_run,
                last_seen_at, first_seen_at, ip_first, ip_last)
             VALUES (?1, ?2, ?3, ?4, ?5, '{}', ?3, 1, 1, 't', 't', ?6, ?7)",
            params![
                feed,
                rule_type,
                key,
                kind,
                if rule_type == "browser" { 0 } else { 1 },
                ip.as_ref().map(|i| &i.0),
                ip.as_ref().map(|i| &i.1)
            ],
        )
        .unwrap();
        c.last_insert_rowid()
    }

    fn all_pages(src: &SqlEntries<'_>, rule_type: RuleType, limit: usize) -> Vec<String> {
        let mut keys = Vec::new();
        let mut cursor: Option<KeyCursor> = None;
        loop {
            let page = src
                .feed_keys(
                    ("f", HEAD),
                    rule_type,
                    None,
                    KeyFilter::All,
                    cursor.as_ref(),
                    limit,
                )
                .unwrap();
            assert!(page.entries.len() <= limit);
            assert_eq!(page.next.is_none(), page.entries.len() < limit);
            keys.extend(page.entries.into_iter().map(|e| e.key));
            match page.next {
                Some(next) => cursor = Some(next),
                None => return keys,
            }
        }
    }

    #[test]
    fn a_feed_s_ip_keys_come_by_key_then_by_address() {
        let (_d, c) = db();
        // Entries without an address first, in key order; then the address rules by first and
        // last address, IPv4 (stored IPv4-mapped) after the low IPv6 addresses and before the
        // high ones.
        for key in [
            "192.0.2.0/24",
            "10.0.0.0/8",
            "2001:db8::/32",
            "10.0.0.0/16",
            "::1",
            "10.0.0.0",
        ] {
            let kind = if key.contains('/') {
                "ip_range"
            } else {
                "ip_literal"
            };
            add(&c, "f", "ip", kind, key);
        }
        add(&c, "f", "ip", "pattern", "zz*");
        add(&c, "f", "ip", "pattern", "10.*");
        add(&c, "f", "dns", "name", "com.example");
        add(&c, "other", "ip", "ip_range", "10.0.0.0/12");
        let closed = add(&c, "f", "ip", "ip_literal", "10.9.9.9");
        c.execute("UPDATE feed_entries SET removed_run = 2 WHERE id = ?1", [closed])
            .unwrap();

        let src = SqlEntries::new(&c);
        let want = [
            "10.*",
            "zz*",
            "::1",
            "10.0.0.0",
            "10.0.0.0/16",
            "10.0.0.0/8",
            "192.0.2.0/24",
            "2001:db8::/32",
        ];
        for limit in [1, 2, 3, 5, 8, 9, 100] {
            assert_eq!(all_pages(&src, RuleType::Ip, limit), want, "pages of {limit}");
        }
        assert_eq!(all_pages(&src, RuleType::Dns, 1), ["com.example"]);
        assert!(all_pages(&src, RuleType::Browser, 4).is_empty());

        // A smaller limit gives a prefix, and a cursor reads the same page again.
        let big = src
            .feed_keys(("f", HEAD), RuleType::Ip, None, KeyFilter::All, None, 6)
            .unwrap();
        let small = src
            .feed_keys(("f", HEAD), RuleType::Ip, None, KeyFilter::All, None, 4)
            .unwrap();
        assert_eq!(small.entries, big.entries[..4]);
        let again = src
            .feed_keys(
                ("f", HEAD),
                RuleType::Ip,
                None,
                KeyFilter::All,
                small.next.as_ref(),
                2,
            )
            .unwrap();
        assert_eq!(again.entries, big.entries[4..]);

        // A range and a filter apply to both parts; the entry closed at run 2 is live at run 1.
        let ranged = src
            .feed_keys(
                ("f", HEAD),
                RuleType::Ip,
                Some(("10.", "10/")),
                KeyFilter::All,
                None,
                100,
            )
            .unwrap();
        let keys: Vec<&str> = ranged.entries.iter().map(|e| e.key.as_str()).collect();
        assert_eq!(keys, ["10.*", "10.0.0.0", "10.0.0.0/16", "10.0.0.0/8"]);
        let blocks = src
            .feed_keys(("f", 1), RuleType::Ip, None, KeyFilter::KeyedBlocks, None, 100)
            .unwrap();
        let keys: Vec<&str> = blocks.entries.iter().map(|e| e.key.as_str()).collect();
        assert_eq!(keys, ["::1", "10.0.0.0", "10.9.9.9"]);
    }

    #[test]
    fn a_key_lookup_yields_dns_and_ip_entries_only() {
        let (_d, c) = db();
        add(&c, "f", "dns", "name", "com.example");
        add(&c, "f", "browser", "cosmetic", "com.example");
        add(&c, "f", "ip", "ip_literal", "192.0.2.7");
        add(&c, "g", "dns", "name", "com.example");
        let src = SqlEntries::new(&c);
        let at = |key: &str| {
            let mut got = Vec::new();
            src.at_key(&[("f", HEAD), ("g", 0), ("f", 1)], key, true, &mut |i, e| {
                got.push((i, e.rule_type, e.raw.is_some()));
                ControlFlow::Continue(())
            })
            .unwrap();
            got.sort();
            got
        };
        // Once per pair that names the feed and reads a run the entry is live at.
        assert_eq!(
            at("com.example"),
            [(0, RuleType::Dns, true), (2, RuleType::Dns, true)]
        );
        assert_eq!(
            at("192.0.2.7"),
            [(0, RuleType::Ip, true), (2, RuleType::Ip, true)]
        );
        assert!(at("192.0.2.7/32").is_empty());
    }
}
