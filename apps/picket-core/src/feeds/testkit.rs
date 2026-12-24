//! Test support for the feed stores (the `testkit` feature, which the integration tests turn
//! on): what a test reads of a feed's stored entries, and how it ages or seeds them, where it
//! read and wrote `feed_entries` before the entries moved to segment files.

use std::sync::Arc;

use anyhow::{Context, Result};
use picket_rules::{Kind, RuleType};
use rusqlite::Connection;

use crate::entries::Entries;
use crate::entries::seg::ts_us;
use crate::state::AppState;
use crate::store::control::{self, Head, SegKind, SegRow, Temp};
use crate::store::feed::{FeedView, Registry, type_index};
use crate::store::record::{Rec, RunRef, Sect, Seen};
use crate::store::segment::SegWriter;
use crate::store::view::Merge;

/// One stored entry in its newest state, with the columns `feed_entries` had.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub id: u64,
    pub rule_type: String,
    pub key: String,
    pub kind: String,
    pub flags: u16,
    pub value_json: String,
    pub raw: String,
    pub line_no: Option<u64>,
    pub first_run: u64,
    pub first_seen_at: String,
    pub last_seen_run: u64,
    pub last_seen_at: String,
    pub dropped_at: Option<String>,
    /// The run that closed it: its own, or the deletion of its feed.
    pub removed_run: Option<u64>,
}

impl Row {
    fn of(v: &FeedView, r: Rec) -> Row {
        let seen = v.last_seen(&r);
        Row {
            id: r.id,
            rule_type: r.rule_type.as_str().to_string(),
            kind: r.kind.as_str().to_string(),
            flags: r.flags,
            line_no: r.line_no,
            first_run: r.first_run.id,
            first_seen_at: ts_us(r.first_seen_us()),
            last_seen_run: seen.id,
            last_seen_at: ts_us(seen.at),
            dropped_at: r.dropped.map(|d| ts_us(d.at)),
            removed_run: r.removed.map(|x| x.id).or(v.closed_run),
            key: r.key,
            value_json: r.value_json,
            raw: r.raw,
        }
    }

    pub fn is_open(&self) -> bool {
        self.removed_run.is_none()
    }
}

fn all(v: &FeedView) -> Result<Vec<Rec>> {
    let mut out = Vec::new();
    for sect in Sect::ALL {
        let mut m = Merge::new(&v.segs, sect);
        while let Some(r) = m.pull()? {
            out.push(r);
        }
    }
    Ok(out)
}

/// Every entry of the stores that have or had feed id `feed` (a deleted feed's among them), by
/// id.
pub fn rows(state: &AppState, feed: &str) -> Vec<Row> {
    let mut out = Vec::new();
    for v in state.entries.registry().stores_of(feed) {
        match all(&v) {
            Ok(recs) => out.extend(recs.into_iter().map(|r| Row::of(&v, r))),
            Err(e) => panic!("the store of feed {feed} cannot be read: {e:#}"),
        }
    }
    out.sort_by_key(|r| r.id);
    out
}

/// The entries of feed `feed`'s live store, as stored.
pub fn records(state: &AppState, feed: &str) -> Vec<Rec> {
    match state.entries.registry().live(feed).map(|v| all(&v)) {
        Some(Ok(recs)) => recs,
        Some(Err(e)) => panic!("the store of feed {feed} cannot be read: {e:#}"),
        None => Vec::new(),
    }
}

/// A plain blocking name added by run `first`, as a `plain` list writes it.
pub fn name(id: u64, host: &str, first: RunRef) -> Rec {
    Rec {
        id,
        rule_type: RuleType::Dns,
        kind: Kind::Name,
        key: picket_rules::name::reverse_dotted(host),
        flags: 3,
        value_json: "{}".to_string(),
        raw: host.to_string(),
        line_no: Some(id),
        place: None,
        first_run: first,
        first_seen: None,
        removed: None,
        seen: Seen::First,
        dropped: None,
        addr: None,
    }
}

/// The stored entry of `rule`, written as `raw` and added by run `first`.
pub fn rule(id: u64, rule: &picket_rules::Rule, raw: &str, first: RunRef) -> Rec {
    Rec {
        id,
        rule_type: rule.rule_type,
        kind: rule.kind,
        key: rule.key.clone(),
        flags: rule.flags.0,
        value_json: rule.value_json(),
        raw: raw.to_string(),
        line_no: Some(id),
        place: None,
        first_run: first,
        first_seen: None,
        removed: None,
        seen: Seen::First,
        dropped: None,
        addr: rule.ip_range().map(|r| (r.first_bytes(), r.last_bytes())),
    }
}

/// An entry store over files in memory for the database `c`, which names no store yet.
pub fn memory(c: &Connection) -> Result<Entries> {
    let fs: crate::store::fs::FsRef = Arc::new(crate::store::fs::MemFs::default());
    let reg = Registry::new(fs, std::path::Path::new("/d"));
    control::load(&reg, c)?;
    Ok(Entries::new(reg))
}

/// Makes `recs` the entries of feed `feed`'s live store in `reg` (one base written here; the
/// store is created when the feed has none), with `head` as its head run (`None` keeps it).
/// Ids, runs and times are the records' own.
pub fn seed(
    c: &Connection,
    reg: &Arc<Registry>,
    feed: &str,
    head: Option<u64>,
    mut recs: Vec<Rec>,
) -> Result<()> {
    let row = control::ensure_store(c, feed)?;
    recs.sort_by(|a, b| a.sect().cmp(&b.sect()).then_with(|| a.cmp_order(b)));
    let tmp = Temp::new(reg, "testkit");
    let mut w = SegWriter::create(reg.fs(), tmp.path(), &reg.staging())?;
    let mut open = [0u64; 3];
    let mut by_kind = crate::store::feed::MatchKindCounts::default();
    let mut dropped_min: [Option<i64>; 3] = [None; 3];
    let mut first_run = row.first_run;
    for r in &recs {
        w.add(r)?;
        if first_run == 0 || r.first_run.id < first_run {
            first_run = r.first_run.id;
        }
        if r.is_open() {
            let t = type_index(r.rule_type);
            open[t] += 1;
            by_kind.add_rec(r);
            if let Some(d) = r.dropped {
                dropped_min[t] = Some(dropped_min[t].map_or(d.at, |m: i64| m.min(d.at)));
            }
        }
    }
    let meta = w.finish()?;
    let run = head.unwrap_or(row.head_run);
    let mut base = None;
    let mut segs = Vec::new();
    if meta.records > 0 {
        let file = SegKind::Base.file_name(control::alloc_seq(c)?);
        control::place(reg, tmp, row.dir, &file)?.keep();
        let seg_row = SegRow::of(file, SegKind::Base, run, &meta);
        segs.push(reg.open_segment(row.dir, &seg_row.file, seg_row.expect())?);
        base = Some(seg_row);
    }
    let head = Head {
        run,
        changed: true,
        open,
        by_kind,
        listed: row.listed,
        dropped_min,
    };
    let row = control::put_base(c, row.dir, base.as_ref(), &head, first_run.min(run))?;
    reg.install(row.view(segs));
    Ok(())
}

/// [`seed`] for a running core's store.
pub async fn put(state: &AppState, feed: &str, head: Option<u64>, recs: Vec<Rec>) -> Result<()> {
    let reg = state.entries.registry().clone();
    let feed = feed.to_string();
    state.db.write(move |c| seed(c, &reg, &feed, head, recs)).await
}

/// Rewrites feed `feed`'s live store with `f` applied to each of its entries: how a test ages a
/// dropped mark or a date that it set with an `UPDATE` before.
pub async fn edit(state: &AppState, feed: &str, mut f: impl FnMut(&mut Rec) + Send + 'static) -> Result<()> {
    let mut recs = records(state, feed);
    for r in &mut recs {
        f(r);
    }
    put(state, feed, None, recs).await
}

/// The live view of feed `feed`.
pub fn view(state: &AppState, feed: &str) -> Result<Arc<FeedView>> {
    state
        .entries
        .registry()
        .live(feed)
        .with_context(|| format!("feed {feed} has no store"))
}

/// Moves every run the entries of feed `feed`'s live store name to time `at` (microseconds):
/// how a test makes a feed's history old.
pub async fn age(state: &AppState, feed: &str, at: i64) -> Result<()> {
    edit(state, feed, move |r| {
        r.first_run.at = at;
        if let Some(t) = &mut r.first_seen {
            *t = (*t).min(at);
        }
        if let Some(x) = &mut r.removed {
            x.at = at;
        }
        if let Seen::Run(x) = &mut r.seen {
            x.at = at;
        }
        if let Some(x) = &mut r.dropped {
            x.at = at;
        }
    })
    .await
}

/// The follow-up queued behind the provider's running check.
pub fn queued_check(feeds: &super::Feeds, provider: &str) -> Option<super::Cause> {
    feeds
        .with(|i| i.providers.get(provider).and_then(|p| p.queued))
        .flatten()
}
