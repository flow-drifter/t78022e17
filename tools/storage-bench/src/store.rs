//! What a storage layout does for the workloads, and the results the driver compares between
//! layouts. Every layout must return the same answers; only where the bytes live differs.

use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::Result;
use serde::Serialize;

use crate::measure::TxnLog;
use crate::model::{BuildMode, BundleSpec, FeedSpec};

/// What one ingest run did.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct IngestOut {
    pub run: i64,
    pub staged: u64,
    pub added: u64,
    pub removed: u64,
    /// `aggregate` entries newly marked dropped.
    pub dropped: u64,
    pub open: u64,
}

/// What one build published.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct BuildOut {
    pub head_id: String,
    /// Keys in the compiled set after the build.
    pub keys: u64,
    /// Keys the build recomputed.
    pub recomputed: u64,
    /// Keys whose compiled value changed (ops).
    pub changed: u64,
    pub pruned: u64,
}

/// One candidate rule of a historical explanation: the feed entry as it stood at the version.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct AttrRow {
    pub feed: String,
    pub id: u64,
    pub rule_type: u8,
    pub kind: u8,
    pub flags: u16,
    pub key: String,
    pub line_no: u32,
    pub first_seen: i64,
    pub raw: String,
}

/// What an explanation gathered.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Attribution {
    /// Keyed and address candidates, sorted.
    pub rows: Vec<AttrRow>,
    /// Pattern rules of the member feeds at their runs (read and cached per feed run).
    pub patterns: u64,
    /// False when the version's inputs are no longer held: distinguishable from no matches.
    pub available: bool,
}

/// One row of the entry list (`GET feeds/{id}/entries`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BrowseRow {
    pub id: u64,
    pub rule_type: u8,
    pub kind: u8,
    pub flags: u16,
    pub key: String,
    pub raw: String,
    pub line_no: u32,
    pub first_run: i64,
    pub first_seen: i64,
    pub dropped_at: i64,
}

/// A feed's stored state, comparable between layouts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct FeedDigest {
    pub open: u64,
    /// Closed entries still held (history); layouts differ in how they keep it, so the driver
    /// compares it only between layouts with the same history model.
    pub closed: u64,
    /// An order-independent digest of the open entries: id, identity, line, first-seen, dropped.
    pub entries: String,
    /// The same without ids (after an interrupted run ids may differ: they are never reused).
    pub content: String,
    /// An order-independent digest of the open entries' raw text.
    pub raw: String,
}

/// Accumulates [`FeedDigest`] from open entries in any order.
#[derive(Default)]
pub struct DigestAcc {
    open: u64,
    entries: u128,
    content: u128,
    raw: u128,
}

impl DigestAcc {
    #[expect(clippy::too_many_arguments, reason = "one stored entry's columns")]
    pub fn add(
        &mut self,
        id: u64,
        rule_type: u8,
        kind: u8,
        flags: u16,
        key: &str,
        value_json: &str,
        line_no: u32,
        first_seen: i64,
        dropped_at: i64,
        raw: &str,
    ) {
        let mut h = blake3::Hasher::new();
        h.update(&[rule_type, kind]);
        h.update(&flags.to_le_bytes());
        h.update(&(key.len() as u32).to_le_bytes());
        h.update(key.as_bytes());
        let v = if value_json.is_empty() { "{}" } else { value_json };
        h.update(v.as_bytes());
        h.update(&line_no.to_le_bytes());
        h.update(&first_seen.to_le_bytes());
        h.update(&dropped_at.to_le_bytes());
        let content = low128(&h);
        h.update(&id.to_le_bytes());
        let entries = low128(&h);
        let mut r = blake3::Hasher::new();
        r.update(&id.to_le_bytes());
        r.update(raw.as_bytes());
        self.open += 1;
        self.entries = self.entries.wrapping_add(entries);
        self.content = self.content.wrapping_add(content);
        self.raw = self.raw.wrapping_add(low128(&r));
    }

    pub fn finish(self, closed: u64) -> FeedDigest {
        FeedDigest {
            open: self.open,
            closed,
            entries: format!("{:032x}", self.entries),
            content: format!("{:032x}", self.content),
            raw: format!("{:032x}", self.raw),
        }
    }
}

fn low128(h: &blake3::Hasher) -> u128 {
    let b = h.finalize();
    let mut x = [0u8; 16];
    x.copy_from_slice(&b.as_bytes()[..16]);
    u128::from_le_bytes(x)
}

/// Where a run of the driver may be cut short (the process aborts there), to test recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrashPoint {
    /// Half-way through applying an ingest's changes.
    IngestMid,
    /// An ingest's new state is complete on disk but not yet published.
    IngestBeforePublish,
    /// Half-way through a build's key pass.
    BuildMid,
    /// A build's outputs are written but not yet published.
    BuildBeforePublish,
}

impl CrashPoint {
    pub fn parse(s: &str) -> Option<CrashPoint> {
        Some(match s {
            "ingest-mid" => CrashPoint::IngestMid,
            "ingest-before-publish" => CrashPoint::IngestBeforePublish,
            "build-mid" => CrashPoint::BuildMid,
            "build-before-publish" => CrashPoint::BuildBeforePublish,
            _ => return None,
        })
    }
}

/// Aborts the process when the driver armed `point` (`BENCH_CRASH_AT`).
pub fn crash_if(point: CrashPoint) {
    static ARMED: std::sync::OnceLock<Option<CrashPoint>> = std::sync::OnceLock::new();
    let armed = ARMED.get_or_init(|| {
        std::env::var("BENCH_CRASH_AT")
            .ok()
            .and_then(|s| CrashPoint::parse(&s))
    });
    if *armed == Some(point) {
        eprintln!("  crash point {point:?}: aborting");
        std::process::abort();
    }
}

/// Browse by entry id, or search the first page in the layout's native search order.
#[derive(Clone, Copy)]
pub enum Browse<'a> {
    After(u64),
    Search(&'a str),
}

impl<'a> Browse<'a> {
    /// Parameters for the layouts that scan both kinds of page in id order.
    pub fn id_filter(self) -> (u64, Option<&'a str>) {
        match self {
            Self::After(id) => (id, None),
            Self::Search(text) => (0, Some(text)),
        }
    }
}

/// A storage layout under test.
pub trait Store {
    /// The durable database a second writer contends on (core.db, or the control store).
    fn probe_db(&self) -> PathBuf;
    /// The log of time slices this layout held that database's writer.
    fn txns(&self) -> TxnLog;

    /// The id of the bundle's newest published head.
    fn head(&mut self, bundle: &str) -> Result<Option<String>>;

    /// One feed run from a downloaded file: parse, diff against the feed's entries, apply.
    fn ingest(&mut self, feed: &FeedSpec, source: &Path) -> Result<IngestOut>;
    /// One bundle build, published as a version.
    fn build(&mut self, bundle: &BundleSpec, mode: BuildMode) -> Result<BuildOut>;

    /// The candidate rules for a name at a published version of a bundle.
    fn attribute_name(&mut self, bundle: &BundleSpec, head_id: &str, name: &str) -> Result<Attribution>;
    /// The candidate rules for an address at a published version of a bundle.
    fn attribute_ip(&mut self, bundle: &BundleSpec, head_id: &str, ip: IpAddr) -> Result<Attribution>;

    /// A page of a feed's open entries.
    fn browse(&mut self, feed: &str, page: Browse<'_>, limit: usize) -> Result<Vec<BrowseRow>>;
    /// Streams a feed's open entries in export order (first seen, line, id); returns the count.
    fn export(&mut self, feed: &str, out: &mut dyn Write) -> Result<u64>;
    fn feed_digest(&mut self, feed: &str) -> Result<FeedDigest>;

    /// Retention: keeps the newest `keep_versions` versions of each bundle and the history they
    /// pin; everything older becomes reclaimable.
    fn retain(&mut self, bundles: &[BundleSpec], keep_versions: usize) -> Result<serde_json::Value>;
    /// Maintenance at an idle boundary: reclaim what retention freed (vacuum and checkpoint, or
    /// compaction and file removal).
    fn maintain(&mut self) -> Result<serde_json::Value>;
    /// What start-up does after a crash: undo or discard unfinished work.
    fn recover(&mut self) -> Result<serde_json::Value>;
    /// A storage breakdown below the component level (tables and indexes, or files).
    fn stats(&mut self) -> Result<serde_json::Value>;
    /// Holds a read snapshot of `feed` open (a slow export) until the returned guard is dropped.
    fn long_reader(&mut self, feed: &str) -> Result<Box<dyn std::any::Any>>;

    /// True when substring searches (`Browse::Search`) return matches in the store's own
    /// key order (stopping once `limit` matches are found) rather than entry-id order.
    fn search_in_key_order(&self) -> bool {
        false
    }
}
