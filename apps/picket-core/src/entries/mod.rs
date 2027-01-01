//! The entry source: every read of feed entries outside the feeds module goes through
//! [`EntrySource`] (#161; docs/decisions/0003-feed-storage.md, The build, step 2).
//!
//! The compiler, replay, retroactive attribution, the lookup scope and the list files ask for
//! entries by statement shape (the rules at a key, a feed's keys in order, its patterns, the
//! entries a run added). They never name a table or a file: [`Entries::open`] hands them a source,
//! and what stores the entries is that source's business.
//!
//! # The contract
//!
//! An entry is addressed by its feed and a run: every method takes the feed with the run to read
//! it at ([`FeedRun`]), and yields only that feed's entries **live at that run**
//! (`first_run ≤ run`, and not closed at or before it). [`HEAD`] as the run reads the open
//! entries. The two reads by run range ([`EntrySource::changed_page`],
//! [`EntrySource::added_by`]) say so. Nothing else is ever yielded: no other feed's entries, no
//! closed ones, so two implementations can be compared read by read.
//!
//! A source that cannot answer for a run (one older than its store keeps) fails with
//! [`Error::Unavailable`], which a caller keeps apart from "no match". Any other failure is
//! [`Error::Store`]; no method reads an error as an absent entry.
//!
//! **Paging.** A paged method returns at most `limit` entries after the cursor, in the order it
//! names, and the cursor after them; the cursor is `None` exactly when the page holds fewer than
//! `limit` entries (the end). Cursors are plain values: cloneable, and reading again from the same
//! cursor gives the same entries. A smaller `limit` returns a prefix of what a larger one returns.
//!
//! **Run resolution** is part of the seam: [`Entries::snapshot`] gives each feed's run to read
//! at, with a pin that keeps those runs readable while the caller holds it.

use std::collections::BTreeMap;
use std::ops::ControlFlow;
use std::sync::Arc;

use picket_rules::{Kind, Rule, RuleType};
use rusqlite::Connection;

use crate::store::feed::Registry;
use crate::store::record::has_conditions;

pub mod seg;
#[cfg(test)]
pub(crate) mod sql;

/// The run that reads a feed's open entries, whatever its newest run is.
pub const HEAD: i64 = i64::MAX;

/// A feed and the run to read it at.
pub type FeedRun<'a> = (&'a str, i64);

/// Each feed's run (`feed_runs_json`).
pub type Runs = BTreeMap<String, i64>;

/// Why a read failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The store does not keep what this run of the feed read. Not "no match".
    #[error("feed {feed} can no longer be read at run {run}")]
    Unavailable { feed: String, run: i64 },
    /// A build then keeps the bundle's last version, and its alert says so.
    #[error(
        "its ignore bundle has more than {max} entries; take some out of the bundle's feeds, or choose another ignore bundle"
    )]
    TooManyIgnored { max: usize },
    #[error(transparent)]
    Store(#[from] anyhow::Error),
}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Error {
        Error::Store(e.into())
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// One stored entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub id: i64,
    pub feed: String,
    pub rule_type: RuleType,
    pub kind: Kind,
    /// The stored key (a reversed name, an address, a pattern, a browser rule's text).
    pub key: String,
    pub flags: u16,
    pub value_json: String,
    pub line_no: Option<i64>,
    /// Where it stands among the feed's rules ([`crate::store::record::Rec::place`]).
    pub place: i64,
    /// The storage form of the first-seen time ([`crate::util::ts`]).
    pub first_seen_at: String,
    pub first_run: i64,
    pub removed_run: Option<i64>,
    /// An address rule's first and last address, as 16 bytes each (IPv4 as IPv4-mapped).
    pub ip: Option<([u8; 16], [u8; 16])>,
    /// The line as written, when the read asked for it.
    pub raw: Option<String>,
}

impl Entry {
    /// The replay predicate: added at or before `run` and not closed at or before it.
    pub fn live_at(&self, run: i64) -> bool {
        self.first_run <= run && self.removed_run.is_none_or(|x| x > run)
    }

    /// The entry as a rule; `None` when its stored identity does not make one.
    pub fn rule(&self) -> Option<Rule> {
        Rule::from_stored(
            self.rule_type.as_str(),
            self.kind.as_str(),
            &self.key,
            self.flags,
            &self.value_json,
        )
        .ok()
    }
}

/// A stored identity (what makes two lines the same entry), for [`EntrySource::identity_at`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ident<'a> {
    pub rule_type: &'a str,
    pub kind: &'a str,
    pub key: &'a str,
    pub flags: u16,
    pub value_json: &'a str,
}

/// Where a scan of a feed's keys resumes ([`EntrySource::feed_keys`]): after the entry with this
/// place in the scan's order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyCursor {
    /// The entry's address range, when it has one: address rules come last, in address order.
    pub ip: Option<([u8; 16], [u8; 16])>,
    pub key: String,
    pub id: i64,
}

/// Where a scan in line order resumes: after this entry's sort key
/// ([`EntrySource::order_page`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderCursor {
    pub place: i64,
    pub rule_type: String,
    pub kind: String,
    pub key: String,
    pub flags: i64,
    pub value_json: String,
    pub id: i64,
}

/// Where a scan in the source's own order resumes ([`EntrySource::ip_scan`],
/// [`EntrySource::changed_page`]). Opaque: only the source that issued it reads it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cursor(pub(crate) Vec<u8>);

/// One page of a paged read.
#[derive(Clone, Debug)]
pub struct Page<C> {
    pub entries: Vec<Entry>,
    /// The cursor after the last entry; `None` when the page is the last.
    pub next: Option<C>,
}

/// Which of a feed's entries a key-ordered scan yields ([`EntrySource::feed_keys`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyFilter {
    /// Every entry.
    All,
    /// Keyed blocks: kinds `name`, `host_mapping` and `ip_literal` with no allow flag.
    KeyedBlocks,
}

impl KeyFilter {
    /// True when the filter takes an entry of this kind and these flags.
    pub fn takes(self, kind: Kind, flags: u16) -> bool {
        match self {
            KeyFilter::All => true,
            KeyFilter::KeyedBlocks => {
                matches!(kind, Kind::Name | Kind::HostMapping | Kind::IpLiteral) && flags & ALLOW_FLAGS == 0
            }
        }
    }
}

/// The flag bits of the allow levels (`picket_rules::Flags::ALL_ALLOW`).
pub const ALLOW_FLAGS: u16 = 204;

/// The entries [`EntrySource::special`] selects: the `dns` and `ip` rules of a feed that are not
/// plain blocking names. Each is defined on the stored columns alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Special {
    /// Kinds `pattern` and `regex`, and the `$badfilter` entries that have no address.
    Patterns,
    /// Entries with an address: IP literals, ranges, and the `$badfilter` entries targeting one.
    IpRules,
    /// `value_json` holds the text `"dnsrewrite"`.
    Rewrites,
    /// `value_json` holds the text `"denyallow_entities"`.
    Entities,
    /// An allow flag is set.
    Exceptions,
    /// Kind `badfilter`.
    Badfilters,
    /// `dns` entries whose key starts with a digit.
    NumericKeys,
    /// Kind `host_mapping`.
    HostMappings,
    /// `value_json` holds a condition or an answer ([`has_conditions`]).
    Conditions,
}

impl Special {
    /// True when the selector takes `e` (which is live and of the feed asked about).
    pub fn takes(self, e: &Entry) -> bool {
        if e.rule_type == RuleType::Browser {
            return false;
        }
        match self {
            Special::Patterns => e.kind.is_pattern() || (e.kind == Kind::Badfilter && e.ip.is_none()),
            Special::IpRules => e.ip.is_some(),
            Special::Rewrites => e.value_json.contains("\"dnsrewrite\""),
            Special::Entities => e.value_json.contains("\"denyallow_entities\""),
            Special::Exceptions => e.flags & ALLOW_FLAGS != 0,
            Special::Badfilters => e.kind == Kind::Badfilter,
            Special::NumericKeys => {
                e.rule_type == RuleType::Dns && e.key.as_bytes().first().is_some_and(u8::is_ascii_digit)
            }
            Special::HostMappings => e.kind == Kind::HostMapping,
            Special::Conditions => has_conditions(&e.value_json),
        }
    }
}

/// The entries of a run's additions [`EntrySource::added_by`] selects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Added {
    /// Every `dns` and `ip` entry.
    Any,
    /// `dns` entries of a kind other than `pattern` and `regex`.
    Keys,
    /// `ip` entries with an address.
    Addresses,
    /// `dns` and `ip` entries of kind `pattern` or `regex`.
    Patterns,
}

impl Added {
    /// True when the selector takes `e` (which the run added).
    pub fn takes(self, e: &Entry) -> bool {
        match self {
            Added::Any => matches!(e.rule_type, RuleType::Dns | RuleType::Ip),
            Added::Keys => e.rule_type == RuleType::Dns && !e.kind.is_pattern(),
            Added::Addresses => e.rule_type == RuleType::Ip && e.ip.is_some(),
            Added::Patterns => matches!(e.rule_type, RuleType::Dns | RuleType::Ip) && e.kind.is_pattern(),
        }
    }
}

/// The line as written and its line number.
pub type RawLine = (String, Option<i64>);

/// Reads of feed entries. See the module docs for what every method guarantees.
pub trait EntrySource {
    /// The `dns` and `ip` entries stored under exactly `key` (an address rule under the text of
    /// its address or range, as its key spells it). `f` gets each with the index of the `feeds`
    /// pair it is live at (once per pair when several pairs name its feed), in no particular
    /// order, until it breaks. Browser rules are not looked up by key.
    fn at_key(
        &self,
        feeds: &[FeedRun<'_>],
        key: &str,
        with_raw: bool,
        f: &mut dyn FnMut(usize, Entry) -> ControlFlow<()>,
    ) -> Result<()>;

    /// As [`Self::at_key`], without materializing all records of the key before invoking `f`.
    /// Callers can break to bound candidate accumulation even for a very large key.
    fn at_key_stream(
        &self,
        feeds: &[FeedRun<'_>],
        key: &str,
        with_raw: bool,
        f: &mut dyn FnMut(usize, Entry) -> ControlFlow<()>,
    ) -> Result<()> {
        self.at_key(feeds, key, with_raw, f)
    }

    /// The `ip` entries whose first address is exactly `first`, as [`Self::at_key`] yields them.
    fn ip_at(
        &self,
        feeds: &[FeedRun<'_>],
        first: &[u8; 16],
        with_raw: bool,
        f: &mut dyn FnMut(usize, Entry) -> ControlFlow<()>,
    ) -> Result<()>;

    /// One page of a feed's entries of one rule type, within `range` (`lo ≤ key < hi`) when
    /// given. The order is (key, id) for the entries without an address, which is every `dns`
    /// and browser entry; the address rules of an `ip` feed follow them, by (first address, last
    /// address, key, id). A range is a seek for all but the address rules.
    fn feed_keys(
        &self,
        feed: FeedRun<'_>,
        rule_type: RuleType,
        range: Option<(&str, &str)>,
        filter: KeyFilter,
        cursor: Option<&KeyCursor>,
        limit: usize,
    ) -> Result<Page<KeyCursor>>;

    /// [`Self::feed_keys`] that stops once it has examined `scan` stored records, whether or not
    /// `filter` took them (at the end of the key's, or address's, group that reaches it): a heavy step stays bounded on a feed whose records the filter mostly
    /// skips (core.md §3), such as the plain addresses of an `ip` feed under
    /// [`KeyFilter::KeyedBlocks`]. Such a page holds fewer than `limit` entries, possibly none,
    /// and still has a cursor: the paging rule of the module docs holds only for pages that end
    /// on `limit` or at the feed's end. The cursor resumes after the last record examined. A
    /// source that reads nothing it does not yield may ignore `scan`.
    #[expect(
        clippy::too_many_arguments,
        reason = "feed_keys' arguments and the scan budget"
    )]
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
        let _ = scan;
        self.feed_keys(feed, rule_type, range, filter, cursor, limit)
    }

    /// The distinct keys `k` with `after < k < hi` under which some feed of `feeds` has a `dns`
    /// entry, ascending, at most `limit`.
    fn keys_between(&self, feeds: &[FeedRun<'_>], after: &str, hi: &str, limit: usize)
    -> Result<Vec<String>>;

    /// A feed's entries that `sel` takes, in no particular order, until `f` breaks.
    fn special(
        &self,
        feed: FeedRun<'_>,
        sel: Special,
        f: &mut dyn FnMut(Entry) -> ControlFlow<()>,
    ) -> Result<()>;

    /// One page of a feed's entries with an address ([`Special::IpRules`]), in the source's own
    /// order.
    fn ip_scan(&self, feed: FeedRun<'_>, cursor: Option<&Cursor>, limit: usize) -> Result<Page<Cursor>>;

    /// One page of a feed's entries of every rule type in the feed's order: by ([`Entry::place`];
    /// rule type and kind as their storage text; key; flags; value; id).
    fn order_page(
        &self,
        feed: FeedRun<'_>,
        cursor: Option<&OrderCursor>,
        limit: usize,
    ) -> Result<Page<OrderCursor>>;

    /// One page of the entries the feed's runs in `(from, to]` added (`by_removed` false: by
    /// `first_run`) or closed (true: by `removed_run`), whatever their state at any run, in the
    /// source's own order.
    fn changed_page(
        &self,
        feed: &str,
        from: i64,
        to: i64,
        by_removed: bool,
        cursor: Option<&Cursor>,
        limit: usize,
    ) -> Result<Page<Cursor>>;

    /// The entries run `run` added to `feed` (`first_run = run`) that `sel` takes, closed since
    /// or not, in no particular order, until `f` breaks.
    fn added_by(
        &self,
        feed: &str,
        run: i64,
        sel: Added,
        with_raw: bool,
        f: &mut dyn FnMut(Entry) -> ControlFlow<()>,
    ) -> Result<()>;

    /// The line and line number of the feed's entry with this identity, when it has one.
    fn identity_at(&self, feed: FeedRun<'_>, ident: &Ident<'_>) -> Result<Option<RawLine>>;

    /// The line and line number of entry `id` of the feed (`None`: the feed has no such entry).
    /// The run says which feed of that id is meant, should one have been deleted and created
    /// again; the entry need not be live at it.
    fn raw_of(&self, feed: FeedRun<'_>, id: i64) -> Result<Option<RawLine>>;
}

/// What keeps a snapshot's runs readable. Dropping it lets the store move on.
#[derive(Clone, Default)]
pub struct Pin(
    #[expect(dead_code, reason = "held, never read: dropping it releases the runs")]
    Option<Arc<dyn std::any::Any + Send + Sync>>,
);

impl std::fmt::Debug for Pin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Pin")
    }
}

/// The runs a job reads its feeds at, the newest entry-changing run of each feed, and the pin
/// that keeps the read runs readable.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub runs: Runs,
    pub changed_runs: Runs,
    pub pin: Pin,
}

/// The handle to the entry store: cheap to clone, and sent into the database closures that read
/// entries.
#[derive(Clone, Debug)]
pub struct Entries {
    reg: Arc<Registry>,
    report_damage: bool,
    /// Kept here, where all who read a bundle's rules find it.
    pub(crate) rich_cuts: Arc<crate::compiler::rich_cut::Known>,
    pub(crate) ignored: Arc<crate::compiler::ignore::Known>,
}

impl Default for Entries {
    /// A store with no feed: nothing is read, so no file is touched.
    fn default() -> Entries {
        Entries::new(Registry::new(
            Arc::new(crate::store::fs::RealFs),
            std::path::Path::new(""),
        ))
    }
}

impl Entries {
    /// The entries of the feed stores `reg` holds the views of.
    pub fn new(reg: Arc<Registry>) -> Entries {
        Entries {
            reg,
            report_damage: true,
            rich_cuts: Arc::default(),
            ignored: Arc::default(),
        }
    }

    /// A diagnostic handle whose read failures never mark active feeds for rebuild.
    pub(crate) fn diagnostic(&self) -> Entries {
        Entries {
            report_damage: false,
            ..self.clone()
        }
    }

    /// Which content `feed` has at `run`: its store, and the run that made it so. `None` without a store, or once the
    /// feed is deleted. What a store has at a run never changes.
    pub fn content_of(&self, feed: &str, run: i64) -> Result<Option<(u64, i64)>> {
        let view = seg::resolve_view(&self.reg, feed, run)?;
        Ok(view.map(|v| {
            let changed = i64::try_from(v.last_changed_run).unwrap_or(i64::MAX);
            (v.dir, run.min(changed))
        }))
    }

    /// The views of the feed stores.
    pub fn registry(&self) -> &Arc<Registry> {
        &self.reg
    }

    /// A source reading the feed stores; `c` answers which ids a run reserved.
    pub fn open<'c>(&self, c: &'c Connection) -> impl EntrySource + 'c {
        seg::SegEntries::new(c, self.reg.clone()).with_damage_reporting(self.report_damage)
    }

    /// A persistent `Send + 'static` reader for ordered point and subtree queries across a fixed
    /// snapshot of feeds, keeping resolved views, weak filter handles, a shared seek cache, and
    /// a lazy range merge heap across steps.
    pub fn open_ordered(&self, feeds: &[FeedRun<'_>]) -> Result<seg::OrderedEntries> {
        seg::OrderedEntries::open(self.reg.clone(), feeds, self.report_damage)
    }

    /// A single-pass bounded-RAM external-sort stream yielding every live entry of `feed` at
    /// `run` in exact [`EntrySource::order_page`] order (`None` when the feed has no store
    /// covering `run`).
    pub fn order_stream(&self, (feed, run): FeedRun<'_>) -> Result<Option<seg::OrderStream>> {
        seg::OrderStream::open(self.reg.clone(), feed, run, self.report_damage)
    }

    /// True when the changes of `feed` since run `from` can still be read: no store of the
    /// feed has dropped what that run saw (a rebuild moves a store's floor above its runs).
    pub fn replayable(&self, feed: &str, from: i64) -> bool {
        self.reg.stores_of(feed).iter().all(|v| {
            let before = |run: u64| i64::try_from(run).is_ok_and(|r| r <= from);
            // A deleted feed's damaged store is not rebuilt: its closure cannot be read.
            if v.closed_run.is_some() && self.reg.is_damaged(v.dir) {
                return v.closed_run.is_some_and(before);
            }
            v.first_run == 0 || !before(v.first_run) || v.readable(from)
        })
    }

    /// False when what `feed` held at `run` can no longer be read: a rebuild of its store ended the
    /// history, or the store of a deleted feed is damaged, which nothing rebuilds.
    pub fn readable(&self, (feed, run): FeedRun<'_>) -> bool {
        self.reg
            .resolve_with_damage(feed, run)
            .is_none_or(|(v, damaged, _)| v.readable(run) && !(damaged && v.closed_run.is_some()))
    }

    /// Snapshots each of `feeds`: `runs` is its newest published run (0 for a feed with none yet,
    /// or the deletion run of a deleted feed with the id when newer); `changed_runs` is its newest
    /// run that changed entries (or that deletion run when newer). The pin holds `runs` readable:
    /// a fold keeps what they read until it is dropped.
    pub fn snapshot<'a>(&self, feeds: impl IntoIterator<Item = &'a str>) -> Snapshot {
        let (runs, changed_runs, pin) = self.reg.snapshot_with_changes(feeds);
        Snapshot {
            runs,
            changed_runs,
            pin: Pin(Some(Arc::new(pin))),
        }
    }
}
