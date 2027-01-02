//! One bundle build (bundles.md §2), a heavy-lane job run in bounded steps (core.md §3: P0 for an
//! incremental build, re-checking the queue between steps so other jobs run between them).
//!
//! | Phase | Step(s) |
//! |---|---|
//! | setup | definition, snapshot runs, mode, previous head, bundle-wide inputs (rewrite ranks, entities) |
//! | order | urlfilter's exact filing when two rewrites can match one query: the bundle in bundle order, a page per step ([`OrderPass`]) |
//! | collect | the changed entries' keys (or every key) into the build's changed keys ([`super::keyset::BuildKeys`]), guardrail checks |
//! | above | the keys above the changed exceptions' names, compiled to see which the expand phase takes ([`Above`]) |
//! | expand | each changed key's listed descendants (a prefix scan of the feeds' keys), bounded keys per step |
//! | keys | per chunk of changed keys: compile, place (hot/cold), prune, diff → the build's ops |
//! | ips, ipfold | the IP rules staged a page per step, then folded into runs a page per step ([`super::ipfold`]), when they may have changed |
//! | patterns | every pattern read, admitted a few per step when the cached admission misses, compiled |
//! | cancellations | the cross-feed guardrail, a chunk of cancellers per step |
//! | warnings | compile-time warnings: matchers a page per step, then the changed keys a page per step ([`super::warn::WarnCheck`]) |
//! | plan … commit | [`super::assemble`]: shard plans, a base per step, a delta per step, segments, head, one commit |
//!
//! **Modes.** *Fresh* (no previous head, or a damaged key set): every key, staged apart from
//! the head's keys and swapped in by the commit (readers such as the browser lists never see a
//! partial key set, README §2 Restarts), every shard a new base. A previous head that doesn't
//! read (a damaged blob, another format) fails the build instead. Every mode plans from the
//! previous head's directories and counters, so a shard number keeps naming one hash range
//! (#153 step 0); without one (a lost head blob, a bundle created again under
//! its id) a fresh build plans from the newest head `bundle_versions` still keeps, such as one an
//! edge runs, with the highest counters of the kept heads (`layout_seed`). *Full* (a definition
//! change, or a member feed whose store was rebuilt since the last build, so its changes since
//! then cannot be read): every key of the old and new state, diffed like an incremental build. *Incremental*:
//! the keys the member feeds' runs since the last build changed, those of the rules that the ignore bundle
//! takes now or took then, plus their listed descendants,
//! the keys of the bundle-wide rules (rewrites, entities) and pending hit promotions.
//!
//! **Snapshot reads.** Each feed is read at the run the setup took ([`super::spec::snapshot`]), so
//! a feed run that lands between steps doesn't show; its dirty mark builds the bundle again
//! afterwards. Work tables are scratch: a restart empties them and re-derives the build
//! (README §2 Restarts).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::ops::ControlFlow;
use std::sync::Arc;

use anyhow::{Result, anyhow};
use picket_bundle::Head;
use picket_bundle::hash::{KeyHash, bundle_hash_seed};
use picket_bundle::rich::{RichBuilder, RichError};
use picket_bundle::shard_dir::ShardDir;
use picket_rules::compile::{KeyValue, Part, covering_subs, is_subsumed};
use picket_rules::exclusion::{address_text, anchor};
use picket_rules::{Flags, RuleType};

use super::BuildCx;
use super::compile::{self, Action, BundleWide, CompileCounts};
use super::guard::Findings;
use super::ignore::{Ignored, Target};
use super::keyset::{BuildKeys, KeySet, Keys, Op, Seed};
use super::rich_cut;
use super::source::{self, View};
use super::spec::{self, Runs, Spec};
use super::store::{self, BuildState};
use crate::config::model::Tier;
use crate::entries::seg::{
    NUMERIC_PREPARE_PER_STEP, ORDER_SCAN_PER_STEP, OrderStep, OrderStream, OrderedEntries,
};
use crate::scheduler::{BoxFuture, HeavyJob, Priority, Step};

/// Keys compiled per step.
pub const KEYS_PER_STEP: usize = 10_000;
/// Descendant keys one expand step reads from the feeds (core.md §3: bounded steps).
pub const DESCENDANT_ROWS_PER_STEP: usize = 20_000;
/// Entries read per collect step.
pub const ENTRIES_PER_STEP: usize = 20_000;
/// Changed entries of the ignore bundle one step looks up.
const IGNORED_PER_STEP: usize = 2_000;
/// Changed keys whose descendants one expand step looks for (at most).
pub const DESCENDANTS_PER_STEP: usize = 5_000;
/// The most pattern rules a bundle holds (the `patterns.bin` reader's cap).
pub const MAX_PATTERN_RULES: usize = picket_bundle::patterns::MAX_ENTRIES;
/// The most IP rules a bundle folds in one build, counted as its feeds list them. Core sorts them on disk, but
/// holds what it publishes: 10 million IPv4 addresses and 5 million names take it to 0.8 GiB
/// (`docs/benchmarks/feed-update-limits.md`).
pub const MAX_IP_RULES: usize = 10_000_000;
/// The most of them for IPv6. Each takes 48 bytes on an edge and in Core. An IPv4 address with a plain block takes
/// about 2 on an edge, any other 16.
pub const MAX_IPV6_RULES: usize = 2_000_000;
/// The most of them for IPv4 in one network like 10.0.0.0/8. A build compares the runs of each such shard, and those
/// of all IPv6, with the ones before, all at once. The most in one of 12 public address lists is 98,000.
pub const MAX_IN_ONE_NET: usize = 2_000_000;
/// Rows one step of urlfilter's exact filing reads (core.md §3: bounded steps).
pub const ORDER_ROWS_PER_STEP: usize = 100_000;
/// Maximum entries kept in [`Ctx::ancestor_cache`] across `Phase::Keys` steps (bounded RAM).
pub const ANCESTOR_CACHE_CAP: usize = 65_536;
/// A build that compiles more entries than this is a large one, about 5 s of work: it goes on at
/// the priority of the full rebuilds, and small jobs run beside it.
pub const LARGE_ENTRIES: usize = 500_000;
/// Changed keys fetched per batch in [`expand_step`].
const EXPAND_BATCH: usize = 512;
/// The most `$dnsrewrite` rules read for the bundle-wide pass.
pub const MAX_WIDE_RULES: usize = 100_000;
/// Provisional shard numbers of a fresh build: this + the key's directory index, until the
/// directory is planned. The top 256 numbers: a fresh build continues the previous head's
/// counters, so its planned numbers grow with the bundle's history and must never reach these
/// (renumbering a range would move rows already given a planned number).
pub const PROVISIONAL: u32 = u32::MAX - 255;

/// How a build reads its keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Fresh,
    Full,
    Incremental,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Fresh => "fresh",
            Mode::Full => "full",
            Mode::Incremental => "incremental",
        }
    }
}

/// What the build's changed entries touched beyond domain keys.
#[derive(Clone, Debug, Default)]
pub struct Touched {
    pub pattern: bool,
    /// An exception pattern was added ([`picket_rules::badfilter::is_pattern_exception`]), or a
    /// `$badfilter` rule on one changed: the cross-feed scan checks it against every key, not only
    /// the changed ones.
    pub pattern_exception: bool,
    pub ip: bool,
    pub browser: bool,
    /// The member feeds whose changed exceptions may have put broad blocks back in force
    /// ([`super::broad::may_lift`]).
    pub lifted: BTreeSet<String>,
    /// The member feeds with a changed rule the bundle compiles (in an incremental build): the
    /// scan of a block bundle's exceptions looks at these alone.
    pub feeds: BTreeSet<String>,
    /// The member feeds that lost a compiled rule: the cross-feed scan's counts of what they
    /// held may have dropped.
    pub removed_from: BTreeSet<String>,
}

impl Touched {
    /// Notes a changed rule of `feed` that the bundle compiles.
    fn rule_of(&mut self, feed: &str, added: bool) {
        if !self.feeds.contains(feed) {
            self.feeds.insert(feed.to_string());
        }
        if !added && !self.removed_from.contains(feed) {
            self.removed_from.insert(feed.to_string());
        }
    }
}

/// The previous version a build continues from.
pub struct Prev {
    pub head: Head,
    pub head_id: String,
    pub rich_bytes: Vec<u8>,
    /// The head's side index ([`super::side_index`]); `None` when its build recorded none or
    /// its blob is gone (the build is then a fresh one).
    pub override_index: Option<Vec<u8>>,
}

/// The most kept heads [`layout_seed`] reads: the newest.
const SEED_HEADS: usize = 16;

/// The head a fresh build without a previous head plans its directories from (#153 step 0): the
/// newest head of the bundle that `bundle_versions` keeps and that reads, in this format and with
/// the bundle's seed, carrying the highest counters of those heads (of the [`SEED_HEADS`] newest).
/// `retire` keeps versions, with their blobs, until retention ages them out. Numbering from 1 would
/// give the numbers those heads use other hash ranges: answers stay right (an edge swaps such
/// shards together, with the new directory), but nearly the whole hot part would swap at once on
/// every edge. A head that doesn't read is passed over: it only seeds the numbering.
fn layout_seed(c: &rusqlite::Connection, data_dir: &std::path::Path, bundle: &str) -> Result<Option<Head>> {
    let seed = bundle_hash_seed(bundle);
    let mut out: Option<Head> = None;
    let (mut next, mut next_cold) = (1u32, 1u32);
    for id in store::kept_heads(c, bundle, SEED_HEADS)? {
        let Ok(Some((head, _))) = store::read_head(c, data_dir, &id) else {
            continue;
        };
        if head.format != picket_bundle::FORMAT
            || head.hash_seed != seed
            || head.dir().is_err()
            || head.cold_dir().is_err()
        {
            continue;
        }
        next = next.max(head.next_shard);
        next_cold = next_cold.max(head.next_cold_shard);
        out.get_or_insert(head);
    }
    Ok(out.map(|mut h| {
        h.next_shard = next;
        h.next_cold_shard = next_cold;
        h
    }))
}

/// How many times builds go ahead of a re-rank before it runs to its end with updates waiting. It
/// bounds both how late a re-rank gets and the work lost to re-ranks that gave up.
pub const MAX_PUT_OFF: u32 = 5;

/// What a build requests besides its feeds (the runtime merges requests while one waits).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Request {
    pub reasons: BTreeSet<String>,
    /// Re-rank auto keys (bundles.md §2 Tiering).
    pub rerank: bool,
    /// The re-rank gave up for what this request asks for, which is counted already
    /// ([`BuildJob::give_way`]).
    pub gave_way: bool,
    /// Build even when nothing changed (the UI's "Build now").
    pub force: bool,
    /// Parts to rebuild as bases (`hot/<shard>`, `cold/<shard>`, `ip/<ip shard>`): another
    /// bundle's build found them the largest overlays on an edge past its `overlay_budget_mib`
    /// (bundles.md §5).
    pub compact: BTreeSet<String>,
}

impl Request {
    pub fn merge(&mut self, o: Request) {
        self.reasons.extend(o.reasons);
        self.rerank |= o.rerank;
        self.gave_way |= o.gave_way;
        self.force |= o.force;
        self.compact.extend(o.compact);
    }
}

/// What a build does about a re-rank it is asked for ([`BuildJob::rerank_turn`]).
#[derive(Clone, Copy, Default)]
struct RerankTurn {
    /// The update goes first: this build doesn't rank.
    update_first: bool,
    /// This build ranks, and gives up when an update waits.
    gives_way: bool,
    /// How many builds went ahead of the re-rank that is due, this one included.
    put_off: u32,
}

/// Everything a build carries between steps.
pub struct Ctx {
    /// The bundle's incarnation when the setup read it (`store::incarnation`): a bundle deleted
    /// and created again since is another one, whose build this isn't (#168).
    pub incarnation: i64,
    /// The bundle-wide digest the last build recorded.
    pub last_digest: Option<String>,
    /// urlfilter's exact filing while the order phase runs.
    pub order: Option<OrderPass>,
    /// The re-rank while it runs.
    pub rerank: Option<super::tier::Rerank>,
    /// The bundle-wide inputs while they are read.
    pub wide_pass: Option<WidePass>,
    pub spec: Spec,
    pub runs: Runs,
    /// Keeps the member feeds readable at `runs` until the build ends.
    pub pin: crate::entries::Pin,
    pub old_runs: Runs,
    /// The feeds of the ignore bundle at the last build.
    old_ignores: Vec<String>,
    /// The last build read their entries another way: each is looked up again.
    ignored_anew: bool,
    /// What the ignore bundle has or had of the two builds' entries, once compared (an incremental build).
    ignored: Option<IgnoredChanges>,
    pub mode: Mode,
    pub prev: Option<Prev>,
    pub seed: u64,
    pub now: String,
    pub wide: Arc<BundleWide>,
    pub wide_digest: String,
    pub wide_changed: bool,
    pub rich: Option<RichBuilder>,
    pub state: BuildState,
    /// The last hit this build saw (the last build's until this one collects its keys).
    pub hits_read: u64,
    /// This build ranks the keys.
    pub ranks: bool,
    /// The build is a re-rank that gives up when an update waits ([`BuildJob::gives_way`]).
    pub gives_way: bool,
    /// How many builds went ahead of the re-rank that is due, this one included.
    pub reranks_put_off: u32,
    pub touched: Touched,
    pub request: Request,
    /// The hot and cold directories keys are placed with during the key pass, and the counters
    /// new shard numbers start from (#153 step 0).
    pub hot_dir: ShardDir,
    pub cold_dir: Option<ShardDir>,
    pub next_shard: u32,
    pub next_cold_shard: u32,
    /// The cold counter a head without a cold part keeps: that of the head the build plans from
    /// (`next_cold_shard` is one past it when that head had no cold part either).
    pub kept_cold_shard: u32,
    pub counts: CompileCounts,
    pub stats: BuildStats,
    pub findings: Findings,
    /// The compile-time warning check while it runs (bundles.md §3; each step applies what it
    /// found).
    pub warn: Option<super::warn::WarnCheck>,
    /// The cross-feed scan while it runs.
    pub cancel: Option<super::guard::CancelScan>,
    /// The warning check was set up.
    pub warn_started: bool,
    pub bad_rows: u64,
    pub ips: Option<super::assemble::IpOutcome>,
    /// The IP pass while it runs: staging, then the fold ([`super::ipfold`]).
    pub ip_load: Option<super::ipfold::IpLoad>,
    pub ip_fold: Option<super::ipfold::IpFold>,
    /// The patterns pass while it runs.
    pub pattern_pass: Option<super::assemble::PatternPass>,
    pub patterns: Option<super::assemble::PatternOutcome>,
    pub assembly: Option<super::assemble::Assembly>,
    /// The keys above the names of the changed exceptions (an incremental build).
    above: Above,
    /// Persistent ordered reader reused across `Phase::Expand` steps (dropped on exit).
    expand_src: Option<OrderedEntries>,
    /// Persistent ordered reader reused across `Phase::Keys` steps (dropped on exit).
    keys_src: Option<OrderedEntries>,
    /// Committed ancestor kept states cached across `Phase::Keys` steps (bounded by
    /// [`ANCESTOR_CACHE_CAP`], strictly isolated from an uncommitted chunk's `local` map).
    ancestor_cache: HashMap<String, Option<(Part, Flags)>>,
}

/// The entries that the ignore bundle gained or lost since the last build.
struct IgnoredChanges {
    left: Vec<Target>,
    now: Arc<Ignored>,
}

/// The keys above the names of an incremental build's changed exceptions. A feed's exception for
/// `x.example.com` changes the exclusions its block at `example.com` carries, so each name above
/// is compiled again. The keys below that block follow only when it no longer covers what it did
/// (a plain block that gets its first exclusion prunes nothing); otherwise an edit under one name
/// would read every key of `com` whenever a feed blocks `com`.
#[derive(Default)]
struct Above {
    /// Reversed names still to look at, ancestors first. With a name come all those above it.
    names: BTreeSet<String>,
    /// The new kept state of the names looked at.
    kept: HashMap<String, Option<(Part, Flags)>>,
    /// The names to compile without the keys below them: changed keys once the expand phase, which
    /// takes every changed key as a root, is over.
    alone: Vec<String>,
    /// More than [`MAX_ABOVE`] names: every key is compared instead.
    too_many: bool,
}

/// The most names above changed exceptions a build looks at one by one.
const MAX_ABOVE: usize = 200_000;

impl Above {
    /// Adds every name above `key` (a reversed name).
    fn add(&mut self, key: &str) {
        self.too_many |= self.names.len() >= MAX_ABOVE;
        if self.too_many {
            self.names.clear();
            return;
        }
        let mut s = key;
        while let Some(i) = s.rfind('.') {
            s = &s[..i];
            if !self.names.insert(s.to_string()) {
                break;
            }
        }
    }
}

/// Counts a build reports (stats_json).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct BuildStats {
    pub changed_keys: u64,
    pub keys_added: u64,
    pub keys_deleted: u64,
    pub keys_changed: u64,
    pub moves: u64,
    pub pruned: u64,
    pub entries_read: u64,
}

enum Phase {
    Setup,
    /// The re-rank, a page per step ([`super::tier::Rerank`]).
    Rank,
    /// The bundle-wide inputs, a bounded step at a time ([`WidePass`]).
    Wide,
    Order,
    Collect(CollectAt),
    Above,
    Expand(ExpandAt),
    Keys {
        cursor: String,
    },
    Ips,
    IpFold,
    Patterns,
    Cancellations,
    Warnings,
    Assemble(super::assemble::Stage),
    Commit,
    Done,
}

impl CollectAt {
    fn start() -> Self {
        CollectAt {
            member: 0,
            pass: 0,
            run_cursor: None,
            key_cursor: None,
            extras: false,
        }
    }
}

/// Where collecting stands: member index, sub-pass and cursor.
#[derive(Clone, Debug)]
struct CollectAt {
    member: usize,
    /// Incremental: 0 = by first_run, 1 = by removed_run; full: index into the member's types.
    pass: usize,
    run_cursor: Option<crate::entries::Cursor>,
    key_cursor: Option<source::KeyCursor>,
    /// The bundle-wide keys and promotions were added.
    extras: bool,
}

/// One build of one bundle.
pub struct BuildJob {
    cx: BuildCx,
    bundle: String,
    phase: Phase,
    ctx: Option<Box<Ctx>>,
    /// The bundle's incarnation the build set up for, kept past the commit's taking of `ctx`: a
    /// failure is recorded for it only.
    incarnation: Option<i64>,
    /// The build ranks, kept likewise: a re-rank that failed isn't due any more.
    ranks: bool,
    started: std::time::Instant,
    /// Set by [`BuildJob::start_fresh`]: what the build it gave up was asked for.
    fresh: Option<Request>,
    /// A build of many entries ([`LARGE_ENTRIES`]), as its first setup finds, or an incremental
    /// one's collecting. It then sets up again: large builds wait for one another, and one that
    /// waits holds none of what it had read.
    large: bool,
    /// The request the first setup took, for the next one.
    asked: Request,
    /// An update that is built before a re-rank ([`BuildJob::rerank_turn`]).
    goes_first: bool,
    /// Holds the bundle's "building" mark; dropping it (end, failure, panic) clears it.
    guard: Option<super::RunGuard>,
}

impl BuildJob {
    pub fn new(cx: BuildCx, bundle: &str) -> Self {
        Self {
            cx,
            bundle: bundle.to_string(),
            phase: Phase::Setup,
            ctx: None,
            incarnation: None,
            ranks: false,
            started: std::time::Instant::now(),
            fresh: None,
            large: false,
            asked: Request::default(),
            goes_first: false,
            guard: None,
        }
    }

    /// How the build reads its keys, once its setup has decided (tests drive builds step by
    /// step).
    pub fn mode_name(&self) -> Option<&'static str> {
        self.ctx.as_ref().map(|c| c.mode.as_str())
    }

    /// The phase the next step runs (tests drive builds step by step).
    pub fn phase_name(&self) -> &'static str {
        match self.phase {
            Phase::Setup => "setup",
            Phase::Rank => "rank",
            Phase::Wide => "wide",
            Phase::Order => "order",
            Phase::Collect(_) => "collect",
            Phase::Above => "above",
            Phase::Expand(_) => "expand",
            Phase::Keys { .. } => "keys",
            Phase::Ips => "ips",
            Phase::IpFold => "ipfold",
            Phase::Patterns => "patterns",
            Phase::Cancellations => "cancellations",
            Phase::Warnings => "warnings",
            Phase::Assemble(super::assemble::Stage::Plan) => "plan",
            Phase::Assemble(super::assemble::Stage::Base(_)) => "base",
            Phase::Assemble(super::assemble::Stage::Delta(_)) => "delta",
            Phase::Assemble(super::assemble::Stage::Ip(_)) => "ipshard",
            Phase::Assemble(super::assemble::Stage::Segments) => "segments",
            Phase::Assemble(super::assemble::Stage::Finish) => "finish",
            Phase::Commit => "commit",
            Phase::Done => "done",
        }
    }

    fn ctx(&mut self) -> Result<&mut Ctx> {
        self.ctx
            .as_deref_mut()
            .ok_or_else(|| anyhow!("build context missing"))
    }

    async fn run_step(&mut self) -> Result<Step> {
        if self.gives_way().await? {
            return self.give_way().await;
        }
        let phase = std::mem::replace(&mut self.phase, Phase::Done);
        self.phase = match phase {
            Phase::Setup => match self.setup().await? {
                None => Phase::Done,
                Some(p) => p,
            },
            Phase::Rank => self.rank().await?,
            Phase::Wide => self.wide().await?,
            Phase::Order => self.order().await?,
            Phase::Collect(at) => {
                let next = self.collect(at).await?;
                let ctx = self.ctx()?;
                let (read, request) = (ctx.stats.entries_read, ctx.request.clone());
                if !self.large && read > self.large_entries() {
                    // An incremental build of many changes.
                    self.large = true;
                    self.asked = request;
                    self.ctx = None;
                    self.cx.keys.end_build(&self.bundle);
                    Phase::Setup
                } else {
                    next
                }
            }
            Phase::Above => self.above().await?,
            Phase::Expand(at) => self.expand(at).await?,
            Phase::Keys { cursor } => self.keys(cursor).await?,
            Phase::Ips => {
                let st = self.cx.clone();
                let ctx = self.ctx()?;
                if !super::assemble::ips_needed(ctx) {
                    ctx.ips = Some(super::assemble::IpOutcome::default());
                    Phase::Patterns
                } else if super::ipfold::load_step(&st, ctx).await? {
                    Phase::IpFold
                } else {
                    Phase::Ips
                }
            }
            Phase::IpFold => {
                let st = self.cx.clone();
                if super::ipfold::fold_step(&st, self.ctx()?).await? {
                    Phase::Patterns
                } else {
                    Phase::IpFold
                }
            }
            Phase::Patterns => {
                let st = self.cx.clone();
                if super::assemble::patterns_step(&st, self.ctx()?).await? {
                    Phase::Cancellations
                } else {
                    Phase::Patterns
                }
            }
            Phase::Cancellations => {
                let st = self.cx.clone();
                if super::guard::cancellations_step(&st, self.ctx()?).await? {
                    Phase::Warnings
                } else {
                    Phase::Cancellations
                }
            }
            Phase::Warnings => self.warnings_step().await?,
            Phase::Assemble(stage) => {
                let cx = self.cx.clone();
                let ctx = self.ctx()?;
                let fresh = ctx.mode == Mode::Fresh;
                match super::assemble::step(&cx, ctx, stage).await {
                    Ok(Some(next)) => Phase::Assemble(next),
                    Ok(None) => Phase::Commit,
                    // The rules that went still have their places in `rich.json`.
                    Err(e) if !fresh && matches!(e.downcast_ref(), Some(RichError::Limits)) => {
                        self.start_fresh()?
                    }
                    Err(e) => return Err(e),
                }
            }
            Phase::Commit => {
                let ctx = self.ctx.take().ok_or_else(|| anyhow!("build context missing"))?;
                super::commit::commit(&self.cx, &self.bundle, *ctx, self.started).await?;
                Phase::Done
            }
            Phase::Done => Phase::Done,
        };
        Ok(if matches!(self.phase, Phase::Done) {
            Step::Done
        } else {
            Step::More
        })
    }

    /// True when this build is a re-rank that can be put off, and an update waits for it that has
    /// something new. After the key pass little is left to do, so it goes on.
    async fn gives_way(&self) -> Result<bool> {
        let before_shards = matches!(
            self.phase,
            Phase::Rank
                | Phase::Wide
                | Phase::Order
                | Phase::Collect(_)
                | Phase::Above
                | Phase::Expand(_)
                | Phase::Keys { .. }
        );
        let Some(ctx) = self.ctx.as_deref().filter(|c| before_shards && c.gives_way) else {
            return Ok(false);
        };
        if !self.cx.compiler.update_waits(&self.bundle) {
            return Ok(false);
        }
        // A request can also come from a saved setting that changes nothing here.
        let (entries, spec) = (self.cx.entries.clone(), ctx.spec.clone());
        let changed = self
            .cx
            .db
            .read(move |_| Ok::<_, anyhow::Error>(spec::snapshot(&entries, &spec).changed_runs))
            .await?;
        Ok(!spec::feeds_up_to_date(&ctx.runs, &changed)
            || super::commit::current_definition(&self.cx, &self.bundle)
                .await
                .is_some_and(|(hash, ignores)| hash != ctx.spec.def_hash || ignores != ctx.spec.ignores))
    }

    /// Ends this re-rank with nothing published. The end of the job submits the request that waits,
    /// which takes the re-rank along; its setup decides which goes first.
    /// Counted first: a stop, or a change taken back, neither loses the re-rank nor its count.
    async fn give_way(&mut self) -> Result<Step> {
        let phase = self.phase_name();
        let ctx = self.ctx()?;
        ctx.reranks_put_off += 1;
        let (incarnation, put_off) = (ctx.incarnation, ctx.reranks_put_off);
        let bundle = self.bundle.clone();
        self.cx
            .db
            .write(move |c| Ok::<_, anyhow::Error>(store::put_rerank_off(c, &bundle, incarnation, put_off)?))
            .await?;
        let ctx = self.ctx.take().ok_or_else(|| anyhow!("build context missing"))?;
        self.phase = Phase::Done;
        tracing::info!(bundle = %self.bundle, phase, put_off, ms = picket_api::duration::as_millis_u64(self.started.elapsed()), "the re-rank gives up for an update that waits");
        let request = Request {
            gave_way: true,
            ..ctx.request.clone()
        };
        drop(ctx);
        self.cx.keys.end_build(&self.bundle);
        self.cx
            .compiler
            .request(&self.cx, &self.bundle, request, Priority::P2);
        Ok(Step::Done)
    }

    /// Starts the build again as a fresh one, which numbers the rules of `rich.json` anew.
    fn start_fresh(&mut self) -> Result<Phase> {
        let ctx = self.ctx.take().ok_or_else(|| anyhow!("build context missing"))?;
        tracing::info!(bundle = %self.bundle, "the rules with conditions changed too much for the previous version's rich.json; the build starts again as a fresh one");
        self.fresh = Some(ctx.request);
        Ok(Phase::Setup)
    }

    /// Runs one warning-check step and releases the changed-key set once warnings finish.
    async fn warnings_step(&mut self) -> Result<Phase> {
        let cx = self.cx.clone();
        if !self.ctx()?.warn_started {
            let check = super::warn::WarnCheck::new(&cx, self.ctx()?).await?;
            let ctx = self.ctx()?;
            ctx.warn = check;
            ctx.warn_started = true;
        }
        if !super::warn::check_step(&cx, self.ctx()?).await? {
            return Ok(Phase::Warnings);
        }
        // Compilation, cancellations and warning checks have finished reading the changed-key set;
        // release any spilled changed-key files for every bundle kind (edge, warn, reference)
        // before base assembly and commit.
        let b = self.bundle.clone();
        let fresh = self.ctx()?.mode == Mode::Fresh;
        let keyset = cx.keys.clone();
        cx.db
            .read(move |c| {
                keyset.build(c, &b, fresh).release_changed();
                Ok::<_, anyhow::Error>(())
            })
            .await?;
        let ctx = self.ctx()?;
        if ctx.spec.has_edge_bundle() {
            return Ok(Phase::Assemble(super::assemble::Stage::Plan));
        }
        // Nothing is assembled: no shard is left that can't split.
        let key = super::guard::aggregate_key(&ctx.spec.id, "cant_split");
        ctx.findings.condition(key, None);
        Ok(Phase::Commit)
    }

    /// True while the bundle is defined (also when the model can't be read: a failure is then
    /// recorded as one).
    /// True while the bundle this build set up for is still defined: not deleted, nor created
    /// again with its id since (#168). True when it can't be read.
    async fn same_bundle(&self) -> bool {
        let Some(incarnation) = self.ctx.as_deref().map(|c| c.incarnation) else {
            return true;
        };
        let b = self.bundle.clone();
        self.cx
            .db
            .read(move |c| Ok::<_, anyhow::Error>(store::incarnation(c, &b)?))
            .await
            .map_or(true, |now| now == Some(incarnation))
    }

    /// Reads the definition, snapshot and previous state; decides the mode. `None`: nothing to
    /// build (or another build of the bundle runs: it takes the request when it ends).
    async fn setup(&mut self) -> Result<Option<Phase>> {
        if self.guard.is_none() {
            let Some(guard) = self.cx.compiler.begin(&self.cx, &self.bundle) else {
                // No event: the build running now announces how it ends, and its end resubmits the
                // requests made meanwhile, whose build announces its own.
                return Ok(None);
            };
            self.guard = Some(guard);
        }
        let mut request = self.cx.compiler.take_request(&self.bundle);
        let start_fresh = self.fresh.is_some();
        request.merge(self.fresh.take().unwrap_or_default());
        request.merge(std::mem::take(&mut self.asked));
        #[cfg(feature = "testkit")]
        if let Some(error) = self.cx.compiler.take_injected_failure(&self.bundle) {
            anyhow::bail!(error);
        }
        // Read before the definition and again after it: the same both times, the definition is its.
        let b = self.bundle.clone();
        let read_first = self
            .cx
            .db
            .read(move |c| Ok::<_, anyhow::Error>(store::incarnation(c, &b)?));
        let read_first = read_first.await?;
        let model = self.cx.config.model().await?;
        let Some(def) = model.bundles.get(&self.bundle).cloned() else {
            // Deleted: its rows go (versions age out with retention).
            super::retire(&self.cx, &self.bundle, None).await?;
            return Ok(None);
        };
        // A proposed split (a tier or `hot_max_mib` change) waits for its dry run (bundles.md §2
        // Tiering): meanwhile the build applies the split the bundle's builds last applied.
        let spec = super::tier::effective_spec(&self.cx, Spec::of(&def, &model)).await?;
        let bundle = self.bundle.clone();
        let dd = self.cx.data_dir.clone();
        let spec2 = spec.clone();
        let entries = self.cx.entries.clone();
        let force = request.force;
        let now = self.cx.clock.now();
        let read =
            self.cx
                .db
                .read(move |c| {
                    let Some(incarnation) = store::incarnation(c, &bundle)? else {
                        return Ok::<_, anyhow::Error>(None);
                    };
                    let snapshot = spec::snapshot(&entries, &spec2);
                    // A row another incarnation left is not this bundle's: it builds afresh.
                    let row = store::build_row(c, &bundle)?.filter(|r| r.incarnation == incarnation);
                    // A routine build writes only what changes, so it wouldn't see a lost file. One is
                    // looked for when a build is asked for, and after a build that failed.
                    let lost_file = match row.as_ref().filter(|r| force || r.status != "ok") {
                        Some(r) => store::missing_file(c, &dd, &bundle, r)?,
                        None => None,
                    };
                    let prev = match row.as_ref().and_then(|r| r.head_id.clone()) {
                        Some(h) => match store::previous_head(c, &dd, &bundle, &h, lost_file.is_some())? {
                            Some(head) => {
                                // A fresh build, as after a lost file, reads neither of these.
                                let read = |id: Option<&str>| match id {
                                    Some(id) if lost_file.is_none() => crate::blobs::read(c, &dd, id),
                                    _ => Ok(None),
                                };
                                let rich_bytes =
                                    read(head.segment(picket_bundle::head::RICH))?.unwrap_or_default();
                                let override_index =
                                    read(row.as_ref().and_then(|r| r.state.override_index.as_deref()))?;
                                Some(Prev {
                                    head,
                                    head_id: h,
                                    rich_bytes,
                                    override_index,
                                })
                            }
                            None => None,
                        },
                        None => None,
                    };
                    let seed_head = match prev {
                        Some(_) => None,
                        None => layout_seed(c, &dd, &bundle)?,
                    };
                    let hot_cost = store::hot_cost(c, &bundle)?;
                    let first_cutoffs = super::tier::first_cutoffs(c, &spec2, incarnation, hot_cost, now)?;
                    let ignored_anew = row.as_ref().is_some_and(|r| {
                        super::ignore::read_otherwise(&entries, &spec2.ignores, &snapshot.runs, &r.state)
                    });
                    // Read this way, what it held can be more than a build takes.
                    let ignored_lost = row.as_ref().filter(|_| ignored_anew).is_some_and(|r| {
                        super::ignore::at(&entries, &r.state.ignores, &r.feed_runs).is_err()
                    });
                    Ok(Some((
                        snapshot,
                        row,
                        prev,
                        seed_head,
                        incarnation,
                        lost_file,
                        hot_cost,
                        first_cutoffs,
                        super::guard::psl_full(c, &bundle)?,
                        (ignored_anew, ignored_lost),
                    )))
                })
                .await?;
        let Some((
            crate::entries::Snapshot {
                runs,
                changed_runs,
                pin,
            },
            row,
            prev,
            seed_head,
            incarnation,
            lost_file,
            hot_cost,
            first_cutoffs,
            psl_full,
            (ignored_anew, ignored_lost),
        )) = read
        else {
            // Deleted since the model was read: as above.
            super::retire(&self.cx, &self.bundle, None).await?;
            return Ok(None);
        };
        if read_first != Some(incarnation) {
            // Deleted and created again meanwhile: the definition read may be the deleted one's.
            if start_fresh {
                self.fresh = Some(request);
            } else {
                self.asked = request;
            }
            return Ok(Some(Phase::Setup));
        }
        self.incarnation = Some(incarnation);
        let seed = bundle_hash_seed(&self.bundle);
        let ok_row = row.as_ref().filter(|r| r.status == "ok" || r.head_id.is_some());
        let prev = prev.filter(|p| p.head.format == picket_bundle::FORMAT && p.head.hash_seed == seed);
        let has_state = if spec.has_edge_bundle() {
            prev.is_some()
        } else {
            ok_row.is_some_and(|r| r.built_at.is_some())
        };
        let old_runs = row.as_ref().map(|r| r.feed_runs.clone()).unwrap_or_default();
        let old_hash = row
            .as_ref()
            .map(|r| r.definition_hash.clone())
            .unwrap_or_default();
        let state = row.as_ref().map(|r| r.state.clone()).unwrap_or_default();
        let hits_read = row.as_ref().map_or(0, |r| r.hits_read);
        // A damaged key set (decision 0003, Start-up): the build compiles every key again and
        // writes every shard as a new base, which edges take as any new version. Nothing on its
        // way reads the damaged files, which stay the view until its commit when a read or the
        // scrub found the damage: not the pending promotions (a fresh build places every key
        // again), nor a re-rank, which waits for a build after this one (the commit asks for
        // one when the hot part is past `hot_max_mib` or the cutoffs are for another one, and the daily one comes anyway).
        let damaged = self.cx.keys.damage(&self.bundle);
        if let Some(why) = &damaged {
            tracing::warn!(bundle = %self.bundle, why = %why, "the bundle's key set is damaged; this build is a full one");
            if request.rerank {
                tracing::info!(bundle = %self.bundle, "the re-rank waits for a build after the full one");
                request.rerank = false;
            }
        }
        // A member whose changes since the last build can no longer be read (its store was
        // rebuilt, which ends what older runs can be asked): every key is compiled again, as
        // after a definition change.
        let replayable = old_runs
            .iter()
            .all(|(feed, run)| self.cx.entries.replayable(feed, *run));
        // An edge bundle's head without its side index (#153 §6.7: none recorded yet, or its blob
        // gone) can't give the build its `overrides.bin` and `answers_digest` from the changes
        // alone: the build stages every key again.
        let no_index = spec.has_edge_bundle() && prev.as_ref().is_some_and(|p| p.override_index.is_none());
        if no_index && has_state && lost_file.is_none() {
            tracing::info!(bundle = %self.bundle, "the bundle's side index is missing; this build is a fresh one");
        }
        if let Some(file) = &lost_file {
            tracing::warn!(bundle = %self.bundle, file = %file, "a file of the bundle's published version is missing; this build writes every file again");
        }
        let up_to_date = spec::feeds_up_to_date(&old_runs, &changed_runs)
            && state.ignores == spec.ignores
            && !ignored_anew;
        // What the ignore bundle held at the last build can't be told any more.
        let ignored_unknown = ignored_lost
            || state.ignores.iter().any(|f| {
                let run = old_runs.get(f).copied().unwrap_or(0);
                run > 0 && !matches!(self.cx.entries.content_of(f, run), Ok(Some(_)))
            });
        let mode = if !has_state || damaged.is_some() || no_index || lost_file.is_some() || start_fresh {
            Mode::Fresh
        } else if old_hash != spec.def_hash || !replayable || ignored_unknown || psl_full && !up_to_date {
            Mode::Full
        } else {
            Mode::Incremental
        };
        if !self.large && mode != Mode::Incremental && self.live_entries(&spec) > self.large_entries() {
            self.large = true;
            // What a build that starts again as a fresh one left.
            self.cx.keys.end_build(&self.bundle);
            if start_fresh {
                self.fresh = Some(request);
            } else {
                self.asked = request;
            }
            return Ok(Some(Phase::Setup));
        }
        // Cutoffs worked out for another limit or other feed tiers: the build that changed them asked
        // for this re-rank, but a stop can have lost its request.
        request.rerank |=
            mode == Mode::Incremental && state.tier.as_ref().is_some_and(|t| !t.hold_for(&spec));
        let hot_bytes = prev.as_ref().map_or(0, |p| {
            p.head.shards.iter().fold(0u64, |n, r| n.saturating_add(r.ram))
        });
        let turn = self.rerank_turn(&mut request, row.as_ref(), &spec, mode, up_to_date, hot_bytes);
        if mode == Mode::Incremental
            && up_to_date
            && !request.force
            && !request.rerank
            && request.compact.is_empty()
            && row.as_ref().is_some_and(|r| r.status == "ok")
            && !(spec.can_promote()
                && super::tier::pending_promotions(&self.cx, &self.bundle, hits_read).await?)
        {
            tracing::debug!(bundle = %self.bundle, "bundle up to date");
            self.cx.compiler.announce(super::BuildEvent::UpToDate {
                bundle: self.bundle.clone(),
            });
            return Ok(None);
        }
        let mut state = state;
        let old_ignores = std::mem::replace(&mut state.ignores, spec.ignores.clone());
        state.ignored_as = super::ignore::READING;
        if spec.hot_max_mib.is_none() || !spec.cold_capable() {
            // Every auto key is hot: no cutoffs.
            state.tier = None;
        }
        if let Some(t) = state.tier.as_mut().filter(|t| t.tiers != spec.tiers()) {
            // This build gives the keys other tiers than they were ranked by.
            t.tiers.clear();
        }
        // A re-rank goes by the tiers the version's keys have. Unless they are known to be this
        // definition's, it is not the last one.
        let tiers = if old_hash == spec.def_hash {
            spec.tiers()
        } else {
            state.tier.as_ref().map(|t| t.tiers.clone()).unwrap_or_default()
        };
        // Cutoffs worked out for another `hot_max_mib` place no key: a build that places every key
        // ranks them first. The commit asks for the re-rank where this build can't do it: after a
        // damaged key set, and for changed tiers.
        let rank_first = mode != Mode::Incremental
            && damaged.is_none()
            && state
                .tier
                .as_ref()
                .is_some_and(|t| Some(t.hot_max_mib) != spec.hot_max_mib);
        // A first split goes by its dry run's cutoff. There is nothing to rank: no name has a tier yet.
        // What a name takes, the cutoff has from the hot part, so that must hold all names of these feeds.
        let all_hot = prev.as_ref().is_some_and(|p| p.head.cold_shards.is_empty());
        let first_cutoffs = first_cutoffs.filter(|_| {
            mode == Mode::Full && state.tier.is_none() && all_hot && old_runs.keys().eq(runs.keys())
        });
        // Without cutoffs so far, the version's names may have no tiers either, and all would count as always
        // hot. This build gives them theirs, and its commit asks for the re-rank if they don't fit.
        let can_rank = mode == Mode::Incremental || state.tier.is_some();
        let rerank = if first_cutoffs.is_some() {
            state.tier = first_cutoffs;
            None
        } else if (can_rank && request.rerank || rank_first) && spec.cold_capable() {
            super::tier::Rerank::new(&spec, tiers, hot_cost.for_rank(state.tier.as_ref(), &spec))
        } else {
            None
        };
        let ranks = rerank.is_some();
        self.ranks = ranks;
        // The bundle-wide inputs (rewrite orders, the entity table) are read in the wide phase;
        // the exact orders follow in the order phase.
        let last_digest = state_digest(&row);
        let rich = match (&prev, mode) {
            // Nothing reads the conditions of its rules from the key set.
            _ if !spec.has_edge_bundle() => RichBuilder::discarding(),
            (Some(p), Mode::Full | Mode::Incremental) => {
                RichBuilder::from_previous(&p.rich_bytes).map_err(|e| anyhow!("previous rich.json: {e}"))?
            }
            _ => RichBuilder::new(),
        };
        // Every mode with a previous head, a fresh one too, plans from its directories and
        // counters (#153 step 0, X1): new shards take numbers the bundle never used, and the
        // same revision keeps its directory. Numbering from 1 again would give a number another
        // hash range, which an edge pairing shards by number would serve under the old one.
        // Without a previous head, a fresh build plans from the head `bundle_versions` keeps.
        let layout = match (&prev, mode) {
            (Some(p), _) => Some(&p.head),
            (None, Mode::Fresh) => seed_head.as_ref(),
            (None, _) => None,
        };
        let (hot_dir, cold_dir, next_shard, next_cold_shard, kept_cold_shard) = match layout {
            Some(h) => {
                let hot = h.dir().map_err(|e| anyhow!("previous head's directory: {e}"))?;
                let cold = h
                    .cold_dir()
                    .map_err(|e| anyhow!("previous head's cold directory: {e}"))?;
                let next_cold = h.next_cold_shard;
                match cold {
                    Some(c) => (hot, Some(c), h.next_shard.max(1), next_cold, next_cold),
                    None => (
                        hot,
                        Some(ShardDir::single(next_cold)),
                        h.next_shard.max(1),
                        next_cold.saturating_add(1),
                        next_cold,
                    ),
                }
            }
            None => (ShardDir::single(0), Some(ShardDir::single(0)), 1, 1, 1),
        };
        // A definition change may add or take away the `browser` rules a member gives: the
        // bundle's and its profiles' lists are rewritten (bundles.md §8 Builds).
        let touched = Touched {
            browser: mode == Mode::Full,
            ..Touched::default()
        };
        tracing::info!(bundle = %self.bundle, mode = mode.as_str(), reasons = ?request.reasons, "bundle build started");
        let now = self.cx.compiler.now(&self.cx.clock);
        let purpose = Action(spec.rules_action());
        self.ctx = Some(Box::new(Ctx {
            incarnation,
            last_digest,
            order: None,
            rerank,
            wide_pass: Some(WidePass::new(purpose)),
            spec,
            runs,
            pin,
            old_runs,
            old_ignores,
            ignored_anew,
            ignored: None,
            mode,
            prev,
            seed,
            now,
            wide: Arc::new(BundleWide {
                purpose,
                ..BundleWide::default()
            }),
            wide_digest: String::new(),
            wide_changed: true,
            rich: Some(rich),
            state,
            hits_read,
            ranks,
            gives_way: turn.gives_way,
            reranks_put_off: turn.put_off,
            touched,
            request,
            hot_dir,
            cold_dir,
            next_shard,
            next_cold_shard,
            kept_cold_shard,
            counts: CompileCounts::default(),
            stats: BuildStats::default(),
            findings: Findings::default(),
            warn: None,
            warn_started: false,
            cancel: None,
            bad_rows: 0,
            ips: None,
            ip_load: Some(super::ipfold::IpLoad::default()),
            ip_fold: None,
            pattern_pass: None,
            patterns: None,
            assembly: None,
            above: Above::default(),
            expand_src: None,
            keys_src: None,
            ancestor_cache: HashMap::new(),
        }));
        let bundle = self.bundle.clone();
        // The work a build before this one left goes: this one starts empty.
        self.cx.keys.end_build(&self.bundle);
        self.cx
            .db
            .write(move |c| {
                if turn.update_first {
                    store::put_rerank_off(c, &bundle, incarnation, turn.put_off)?;
                }
                Ok::<_, anyhow::Error>(store::clear_work(c, &bundle)?)
            })
            .await?;
        Ok(Some(if self.ctx()?.rerank.is_some() {
            Phase::Rank
        } else {
            Phase::Wide
        }))
    }

    /// Decides whether a build that is asked for a re-rank does it, or builds the update first and
    /// leaves the re-rank to the build its commit asks for. Only incremental builds do that: the others
    /// go through every key anyway.
    fn rerank_turn(
        &mut self,
        request: &mut Request,
        row: Option<&store::BuildRow>,
        spec: &Spec,
        mode: Mode,
        up_to_date: bool,
        hot_bytes: u64,
    ) -> RerankTurn {
        let Some(row) = row else {
            return RerankTurn::default();
        };
        let mut turn = RerankTurn {
            put_off: row.reranks_put_off,
            ..RerankTurn::default()
        };
        if mode != Mode::Incremental {
            return turn;
        }
        if self.goes_first {
            // Set up again, as a large build is: it is counted already.
            request.rerank = false;
            return turn;
        }
        // One that is due: a stop can have lost its request. After a failed build it waits for one
        // that succeeds, whose commit asks for it.
        request.rerank |= turn.put_off > 0 && row.status == "ok";
        // Before the first re-rank every auto key is hot, however many: that one isn't put off. Nor is
        // one that brings the hot part back within its limit, which protects the edge's memory. When
        // the hot-tier keys alone pass it (no last hot key), a re-rank can't.
        let tier = row.state.tier.as_ref().filter(|_| spec.cold_capable());
        let can_wait = tier
            .zip(spec.hot_max_mib)
            .is_some_and(|(t, mib)| t.last_hot.is_none() || hot_bytes <= super::tier::limit_bytes(mib));
        if !request.rerank || !can_wait {
            return turn;
        }
        let update_first = !up_to_date && (request.gave_way || turn.put_off < MAX_PUT_OFF);
        if update_first {
            request.rerank = false;
            self.goes_first = true;
            turn.update_first = true;
            // Until a failed build is followed by one that succeeds, it is the same update.
            if !request.gave_way && (row.status == "ok" || turn.put_off == 0) {
                turn.put_off += 1;
            }
            tracing::info!(bundle = %self.bundle, put_off = turn.put_off, "an update is built before the re-rank");
        } else if turn.put_off >= MAX_PUT_OFF {
            tracing::info!(bundle = %self.bundle, put_off = turn.put_off, "the re-rank was put off as often as it may be; it runs to its end, and updates wait");
        } else {
            turn.gives_way = true;
        }
        turn
    }

    /// The entries of the member feeds now.
    fn live_entries(&self, spec: &Spec) -> u64 {
        let reg = self.cx.entries.registry();
        let of = |feed: &str| reg.live(feed).map_or(0, |v| v.open.iter().sum::<u64>());
        spec.members.iter().map(|m| of(&m.feed)).sum()
    }

    /// [`LARGE_ENTRIES`] (tests that take small steps have few entries too).
    fn large_entries(&self) -> u64 {
        self.cx.compiler.step_rows(LARGE_ENTRIES) as u64
    }

    /// One re-rank step; at its end the new cutoffs place this build's keys.
    async fn rank(&mut self) -> Result<Phase> {
        let st = self.cx.clone();
        let bundle = self.bundle.clone();
        let ctx = self.ctx()?;
        let mut rr = ctx.rerank.take().ok_or_else(|| anyhow!("re-rank missing"))?;
        match super::tier::rerank_step(&st, &bundle, &mut rr).await? {
            Some(cutoffs) => {
                ctx.state.tier = cutoffs;
                Ok(Phase::Wide)
            }
            None => {
                ctx.rerank = Some(rr);
                Ok(Phase::Rank)
            }
        }
    }

    /// One step of the bundle-wide inputs; at their end, urlfilter's exact filing when two
    /// rewrites can match one query, else the collect phase.
    async fn wide(&mut self) -> Result<Phase> {
        let st = self.cx.clone();
        let ctx = self.ctx()?;
        let mut pass = ctx
            .wide_pass
            .take()
            .ok_or_else(|| anyhow!("bundle-wide pass missing"))?;
        let Some((wide, wanted)) = pass.step(&st, ctx).await? else {
            ctx.wide_pass = Some(pass);
            return Ok(Phase::Wide);
        };
        let digest = wide_digest(&wide);
        ctx.wide_changed = ctx.last_digest != Some(digest.clone());
        ctx.wide_digest = digest;
        if let Some(r) = ctx.rich.as_mut() {
            r.set_entities(wide.entities.clone());
        }
        // A feed that comes to have too many exceptions, or no longer has, starts or stops applying
        // every one of them, not only those that changed: every key is compared.
        if ctx.mode == Mode::Incremental && ctx.state.exceptions_left_out != wide.too_many.feeds {
            ctx.mode = Mode::Full;
        }
        ctx.state.exceptions_left_out.clone_from(&wide.too_many.feeds);
        // So does moving the place where the rules with conditions are cut, for those between.
        let cut = wide.rich_cut.as_ref().map(|cut| format!("{cut:?}"));
        if ctx.mode == Mode::Incremental && ctx.state.rich_cut != cut {
            ctx.mode = Mode::Full;
        }
        ctx.state.rich_cut = cut;
        ctx.order = wide.exact_orders.then(|| OrderPass {
            filer: picket_rules::order::OrderFiler::default(),
            left: wanted.iter().cloned().collect(),
            wanted,
            orders: HashMap::new(),
            feed: 0,
            stream: None,
            wide: wide.clone(),
        });
        ctx.wide = Arc::new(wide);
        Ok(if ctx.order.is_some() {
            Phase::Order
        } else {
            Phase::Collect(CollectAt::start())
        })
    }

    /// One bounded step of urlfilter's exact filing ([`OrderPass`]); runs on `spawn_blocking`
    /// without holding any SQLite lock, using a single-pass bounded-RAM [`OrderStream`]. At the
    /// end the orders join the bundle-wide inputs.
    async fn order(&mut self) -> Result<Phase> {
        let ctx = self.ctx()?;
        let mut pass = ctx.order.take().ok_or_else(|| anyhow!("order pass missing"))?;
        let (spec, runs) = (ctx.spec.clone(), ctx.runs.clone());
        let page_rows = self.cx.compiler.order_rows();
        let entries = self.cx.entries.clone();
        let mut feed_idx = pass.feed;
        let mut stream = pass.stream.take();
        enum OrderOut {
            Scanning {
                feed_idx: usize,
                stream: OrderStream,
            },
            Rows {
                feed_idx: usize,
                stream: Option<OrderStream>,
                rows: Vec<source::Row>,
                bad: u64,
            },
            Done,
        }
        let outcome = tokio::task::spawn_blocking(move || -> Result<OrderOut> {
            let view = View::with_browser(&entries, &spec, &runs)?;
            let feeds: Vec<String> = view.feeds().map(|(f, _)| f.to_string()).collect();
            let mut active = match stream.take() {
                Some(s) => s,
                None => loop {
                    let Some(feed) = feeds.get(feed_idx) else {
                        return Ok(OrderOut::Done);
                    };
                    if let Some(s) = view.order_stream(feed)? {
                        break s;
                    }
                    feed_idx += 1;
                },
            };
            match active.step(ORDER_SCAN_PER_STEP, page_rows)? {
                OrderStep::Scanning => Ok(OrderOut::Scanning {
                    feed_idx,
                    stream: active,
                }),
                OrderStep::Rows { entries: raw, done } => {
                    let mut bad = 0u64;
                    let rows: Vec<source::Row> =
                        raw.into_iter().filter_map(|e| view.row_of(e, &mut bad)).collect();
                    let (next_feed, next_stream) = if done {
                        (feed_idx + 1, None)
                    } else {
                        (feed_idx, Some(active))
                    };
                    Ok(OrderOut::Rows {
                        feed_idx: next_feed,
                        stream: next_stream,
                        rows,
                        bad,
                    })
                }
            }
        })
        .await
        .map_err(|e| anyhow!("order step join: {e}"))??;
        let ctx = self.ctx()?;
        match outcome {
            OrderOut::Scanning { feed_idx, stream } => {
                pass.feed = feed_idx;
                pass.stream = Some(stream);
                ctx.order = Some(pass);
                Ok(Phase::Order)
            }
            OrderOut::Rows {
                feed_idx,
                stream,
                rows,
                bad,
            } => {
                ctx.bad_rows += bad;
                for row in &rows {
                    let o = pass.filer.push(&row.rule);
                    if pass.left.remove(&row.order)
                        && let Some(o) = o
                    {
                        pass.orders.insert(row.order.clone(), o);
                    }
                }
                pass.feed = feed_idx;
                pass.stream = stream;
                ctx.order = Some(pass);
                Ok(Phase::Order)
            }
            OrderOut::Done => {
                let mut wide = pass.wide;
                wide.orders = ranked_orders(pass.wanted, &pass.orders);
                let digest = wide_digest(&wide);
                ctx.wide_changed = ctx.last_digest.as_deref() != Some(digest.as_str());
                ctx.wide_digest = digest;
                ctx.wide = Arc::new(wide);
                Ok(Phase::Collect(CollectAt::start()))
            }
        }
    }

    /// Fills the build's changed keys (bundles.md §2 "Changed entries", "Changed keys").
    async fn collect(&mut self, mut at: CollectAt) -> Result<Phase> {
        let bundle = self.bundle.clone();
        let keyset = self.cx.keys.clone();
        let ctx = self.ctx()?;
        if !at.extras {
            // Bundle-wide keys (rewrites, entities), promotions, and in a full build the old
            // state's keys.
            let keys: Vec<String> = ctx.wide_keys();
            let mode = ctx.mode;
            let promotions = ctx.spec.can_promote();
            let rerank = ctx.request.rerank && ctx.spec.cold_capable();
            let last = ctx.hits_read;
            // The build's work files take the keys; `core.db` is only read (the hits), so this holds no
            // writer while a full build walks the whole head.
            let hits_read = self
                .cx
                .db
                .read(move |c| {
                    // Before any key is placed: a hit stored from here on is the next build's.
                    let hits_read = crate::store::control::last_hit(c)?;
                    let build = keyset.build(c, &bundle, mode == Mode::Fresh);
                    build.add_changed(&keys)?;
                    if mode == Mode::Full {
                        build.seed(Seed::All)?;
                    }
                    // Cold auto keys with a hit the last build didn't see (promotions).
                    if promotions && mode == Mode::Incremental {
                        build.seed(Seed::ColdHitAfter(last))?;
                    }
                    // New cutoffs: every auto key may change part (its
                    // descendants follow in the expand phase).
                    if rerank && mode == Mode::Incremental {
                        build.seed(Seed::Auto)?;
                    }
                    Ok::<_, anyhow::Error>(hits_read)
                })
                .await?;
            self.ctx()?.hits_read = hits_read;
            at.extras = true;
            return Ok(Phase::Collect(at));
        }
        let ctx = self.ctx()?;
        let Some(m) = ctx.spec.members.get(at.member).cloned() else {
            if ctx.mode == Mode::Incremental && self.ignored_changes().await? {
                return Ok(Phase::Collect(at));
            }
            let ctx = self.ctx()?;
            if let Some(feed) = ctx.touched.lifted.pop_first() {
                self.lifted_blocks(feed).await?;
                return Ok(Phase::Collect(at));
            }
            return Ok(match ctx.mode {
                Mode::Incremental => Phase::Above,
                Mode::Fresh | Mode::Full => Phase::Keys {
                    cursor: String::new(),
                },
            });
        };
        let next_member = |at: &CollectAt| CollectAt {
            member: at.member + 1,
            pass: 0,
            run_cursor: None,
            key_cursor: None,
            extras: true,
        };
        let new_run = ctx.runs.get(&m.feed).copied().unwrap_or(0);
        let mode = ctx.mode;
        let compiled = ctx.spec.compiled_types(&m);
        if mode == Mode::Incremental {
            let old_run = ctx.old_runs.get(&m.feed).copied().unwrap_or(0);
            if new_run <= old_run || at.pass > 1 {
                return Ok(Phase::Collect(next_member(&at)));
            }
            let (feed, by_removed, cursor) = (m.feed.clone(), at.pass == 1, at.run_cursor.take());
            let entries = self.cx.entries.clone();
            let (page, next) = self
                .cx
                .db
                .read(move |c| {
                    Ok::<_, anyhow::Error>(source::changed_page(
                        &entries.open(c),
                        &feed,
                        old_run,
                        new_run,
                        by_removed,
                        cursor.as_ref(),
                        ENTRIES_PER_STEP,
                    )?)
                })
                .await?;
            self.absorb(&m, &compiled, page.into_iter().map(Entry::Changed).collect())
                .await?;
            match next {
                Some(c) => at.run_cursor = Some(c),
                None => {
                    at.pass += 1;
                    at.run_cursor = None;
                }
            }
            return Ok(Phase::Collect(at));
        }
        // Fresh / full: every key of the member's types.
        let types: Vec<RuleType> = {
            let mut t = compiled.clone();
            if m.takes(RuleType::Browser) && ctx.spec.has_browser_list() {
                ctx.touched.browser = true;
            }
            t.dedup();
            t
        };
        let Some(rt) = types.get(at.pass).copied() else {
            return Ok(Phase::Collect(next_member(&at)));
        };
        let (feed, cursor) = (m.feed.clone(), at.key_cursor.take());
        let entries = self.cx.entries.clone();
        let (page, next) = self
            .cx
            .db
            .read(move |c| {
                Ok::<_, anyhow::Error>(source::keys_page(
                    &entries.open(c),
                    &feed,
                    new_run,
                    rt,
                    cursor.as_ref(),
                    ENTRIES_PER_STEP,
                )?)
            })
            .await?;
        let entries = page
            .into_iter()
            .map(|(key, kind, flags, value_json)| Entry::Current {
                rule_type: rt,
                key,
                kind,
                flags,
                value_json,
            })
            .collect();
        self.absorb(&m, &compiled, entries).await?;
        match next {
            Some(c) => at.key_cursor = Some(c),
            None => {
                at.pass += 1;
                at.key_cursor = None;
            }
        }
        Ok(Phase::Collect(at))
    }

    /// Classifies a page of entries: keys into the work table, touched parts, guardrail checks.
    async fn absorb(&mut self, m: &spec::Member, compiled: &[RuleType], entries: Vec<Entry>) -> Result<()> {
        let entries_store = self.cx.entries.clone();
        let db = self.cx.db.clone();
        let ctx = self.ctx()?;
        let mut keys: Vec<String> = Vec::new();
        let mut hits: Vec<super::guard::Hit> = Vec::new();
        // `$badfilter` rules of the last build that left: what they cancelled may be in force
        // again.
        let mut lifted: Vec<picket_rules::Rule> = Vec::new();
        ctx.stats.entries_read += entries.len() as u64;
        for e in &entries {
            let (rule_type, kind, key, flags, value_json, added, built) = match e {
                Entry::Changed(c) => (
                    RuleType::parse(&c.rule_type),
                    c.kind.as_str(),
                    c.key.as_str(),
                    c.flags,
                    c.value_json.as_str(),
                    c.added,
                    c.built,
                ),
                Entry::Current {
                    rule_type,
                    key,
                    kind,
                    flags,
                    value_json,
                } => (
                    Some(*rule_type),
                    kind.as_str(),
                    key.as_str(),
                    *flags,
                    value_json.as_str(),
                    true,
                    false,
                ),
            };
            let Some(rt) = rule_type else { continue };
            if rt == RuleType::Browser {
                if m.takes(RuleType::Browser) {
                    ctx.touched.browser = true;
                }
                continue;
            }
            if !compiled.contains(&rt) {
                continue;
            }
            ctx.touched.rule_of(&m.feed, added);
            let t = source::touch(kind, key, rt.as_str(), flags, value_json);
            if let Some(k) = t.key {
                keys.push(k);
            }
            ctx.touched.pattern |= t.pattern;
            ctx.touched.ip |= t.ip;
            if ctx.mode == Mode::Incremental
                && ctx.spec.isolates_feeds()
                && Flags(flags).intersects(Flags::ALL_ALLOW)
                && let Ok(rule) = picket_rules::Rule::from_stored(rt.as_str(), kind, key, flags, value_json)
            {
                keys.extend(ctx.exception_changed(&m.feed, &rule));
            }
            // A `$badfilter` rule on an exception pattern puts it in or out of force.
            if t.pattern
                && !ctx.touched.pattern_exception
                && Flags(flags).intersects(Flags::ALL_ALLOW)
                && picket_rules::Rule::from_stored(rt.as_str(), kind, key, flags, value_json).is_ok_and(|r| {
                    r.is_badfilter() || added && picket_rules::badfilter::is_pattern_exception(&r)
                })
            {
                ctx.touched.pattern_exception = true;
            }
            if added {
                hits.extend(super::guard::check_entry(
                    &ctx.spec, m, rt, kind, key, flags, value_json,
                ));
            } else if built
                && kind == picket_rules::Kind::Badfilter.as_str()
                && let Ok(b) = picket_rules::Rule::from_stored(rt.as_str(), kind, key, flags, value_json)
            {
                lifted.push(b);
            }
        }
        if !(hits.is_empty() && lifted.is_empty()) {
            let (spec, runs, feed) = (ctx.spec.clone(), ctx.runs.clone(), m.feed.clone());
            let local = ctx.wide.local.clone();
            let hits = db
                .read(move |c| {
                    let view = View::new(&entries_store, &spec, &runs)?;
                    super::guard::in_force(c, &view, local.as_deref(), &feed, &lifted, hits)
                })
                .await?;
            ctx.findings.take(hits);
        }
        keys.sort();
        keys.dedup();
        ctx.stats.changed_keys += keys.len() as u64;
        self.add_changed(keys).await?;
        Ok(())
    }

    /// One step over the entries that the ignore bundle gained or lost: the rules they take change as if their
    /// feeds had gained or lost them. True while there are more.
    async fn ignored_changes(&mut self) -> Result<bool> {
        let entries = self.cx.entries.clone();
        let db = self.cx.db.clone();
        let ctx = self.ctx()?;
        let Some(changes) = ctx.ignored.as_mut() else {
            let (spec, old, new) = (ctx.spec.clone(), ctx.old_runs.clone(), ctx.runs.clone());
            let (old_ignores, anew) = (ctx.old_ignores.clone(), ctx.ignored_anew);
            let changes = tokio::task::spawn_blocking(move || {
                let was = super::ignore::at(&entries, &old_ignores, &old)?;
                let now = super::ignore::at(&entries, &spec.ignores, &new)?;
                let mut left = was.changed(&now);
                if anew {
                    left.extend(now.iter().filter(|t| was.contains(t)).cloned());
                }
                Ok::<_, crate::entries::Error>(IgnoredChanges { left, now })
            });
            let changes = changes.await.map_err(|e| anyhow!("the ignored entries: {e}"))??;
            let more = !changes.left.is_empty();
            ctx.ignored = Some(changes);
            return Ok(more);
        };
        let rest = changes.left.len().saturating_sub(IGNORED_PER_STEP);
        let page = changes.left.split_off(rest);
        if page.is_empty() {
            return Ok(false);
        }
        let (spec, runs, now) = (ctx.spec.clone(), ctx.runs.clone(), Arc::clone(&changes.now));
        let local = ctx.wide.local.clone();
        let (keys, touched, findings) = db
            .read(move |c| {
                let view = View::new(&entries, &spec, &runs)?;
                let (mut keys, mut touched) = (Vec::new(), Touched::default());
                let mut back: BTreeMap<&str, Vec<super::guard::Hit>> = BTreeMap::new();
                for target in &page {
                    let in_force = !now.contains(target);
                    let taken = view.taken_by(c, target)?;
                    // An IPv6 address as a pattern isn't found in every spelling.
                    touched.pattern |= matches!(target.address(), Some(std::net::IpAddr::V6(_)))
                        || taken.iter().any(|(_, e)| e.kind == picket_rules::Kind::Pattern);
                    if !taken.is_empty() {
                        keys.extend(target.domain_key());
                        touched.ip |= matches!(target, Target::Range(_));
                    }
                    for (m, e) in taken {
                        touched.rule_of(&m.feed, in_force);
                        let (rt, kind) = (e.rule_type, e.kind.as_str());
                        let hit =
                            super::guard::check_entry(&spec, m, rt, kind, &e.key, e.flags, &e.value_json);
                        back.entry(&m.feed).or_default().extend(hit.filter(|_| in_force));
                    }
                }
                let mut findings = Vec::new();
                for (feed, hits) in back {
                    findings.extend(super::guard::in_force(
                        c,
                        &view,
                        local.as_deref(),
                        feed,
                        &[],
                        hits,
                    )?);
                }
                Ok::<_, anyhow::Error>((keys, touched, findings))
            })
            .await?;
        let ctx = self.ctx()?;
        ctx.touched.ip |= touched.ip;
        ctx.touched.pattern |= touched.pattern;
        ctx.touched.feeds.extend(touched.feeds);
        ctx.touched.removed_from.extend(touched.removed_from);
        // Which browser rules an entry takes isn't looked up: their key is their text.
        let browser = |m: &spec::Member| m.downloaded && m.takes(RuleType::Browser);
        ctx.touched.browser |= ctx.spec.has_browser_list() && ctx.spec.members.iter().any(browser);
        ctx.findings.take(findings);
        ctx.stats.changed_keys += keys.len() as u64;
        self.add_changed(keys).await?;
        Ok(true)
    }

    /// Finds the broad blocks of `feed` its changed exceptions put back in force.
    async fn lifted_blocks(&mut self, feed: String) -> Result<()> {
        let entries = self.cx.entries.clone();
        let db = self.cx.db.clone();
        let ctx = self.ctx()?;
        let Some(m) = ctx.spec.member(&feed).cloned() else {
            return Ok(());
        };
        let (spec, old, new) = (ctx.spec.clone(), ctx.old_runs.clone(), ctx.runs.clone());
        let found = db
            .read(move |c| super::guard::lifted_by_exceptions(c, &entries, &spec, &m, (&old, &new)))
            .await?;
        ctx.findings.add(found);
        Ok(())
    }

    /// Adds keys to the build's changed keys.
    async fn add_changed(&mut self, keys: Vec<String>) -> Result<()> {
        let bundle = self.bundle.clone();
        let keyset = self.cx.keys.clone();
        let fresh = self.ctx()?.mode == Mode::Fresh;
        // Only the build's work files are written: this holds no writer of `core.db`.
        self.cx
            .db
            .read(move |c| keyset.build(c, &bundle, fresh).add_changed(&keys))
            .await?;
        Ok(())
    }

    /// Adds each changed key's listed descendants (bundles.md §2 "Changed keys": a prefix scan of
    /// the feeds' keys on the reversed name), bounded per step (core.md §3): at most
    /// [`DESCENDANTS_PER_STEP`] changed keys and [`DESCENDANT_ROWS_PER_STEP`] descendants, a key
    /// with more descendants continuing in the next step from where its scan stopped. A changed key
    /// below another changed key is skipped: its descendants are among its ancestor's, which sorts
    /// first; so are the descendants this phase adds.
    async fn expand(&mut self, at: ExpandAt) -> Result<Phase> {
        let bundle = self.bundle.clone();
        let entries = self.cx.entries.clone();
        let keyset = self.cx.keys.clone();
        let ctx = self.ctx()?;
        let fresh = ctx.mode == Mode::Fresh;
        // Include all compiled member feeds so numeric wildcard removals also rediscover IPv4
        // literals (`RuleType::Ip`) held by IP-only members; skip expansion entirely when no
        // member contributes `dns` rules (only `dns` rules can act as wildcard ancestors).
        let (feeds, dns_mask, ip_mask) = {
            let view = View::new(&entries, &ctx.spec, &ctx.runs)?;
            let feeds: Vec<(String, i64)> = view.feeds().map(|(f, r)| (f.to_string(), r)).collect();
            (feeds, view.dns_mask(), view.ip_mask())
        };
        if !dns_mask.iter().any(|&b| b) {
            ctx.expand_src = None;
            return self.expanded().await;
        }
        let mut ordered = match ctx.expand_src.take() {
            Some(src) => src,
            None => {
                let pairs: Vec<(&str, i64)> = feeds.iter().map(|(f, r)| (f.as_str(), *r)).collect();
                entries.open_ordered(&pairs)?
            }
        };
        let (next, added, ordered_back) = self
            .cx
            .db
            .read(move |c| {
                let (next, added) = expand_step(
                    &mut ordered,
                    &dns_mask,
                    &ip_mask,
                    &keyset.build(c, &bundle, fresh),
                    at,
                )?;
                Ok::<_, anyhow::Error>((next, added, ordered))
            })
            .await?;
        let ctx = self.ctx()?;
        if next.is_some() {
            ctx.expand_src = Some(ordered_back);
        } else {
            drop(ordered_back);
        }
        if !added.is_empty() {
            self.insert_descendants(added).await?;
        }
        match next {
            Some(at) => Ok(Phase::Expand(at)),
            None => self.expanded().await,
        }
    }

    /// Ends the expand phase: the keys compiled without those below them join the changed keys.
    async fn expanded(&mut self) -> Result<Phase> {
        let alone = std::mem::take(&mut self.ctx()?.above).alone;
        if !alone.is_empty() {
            self.insert_descendants(alone).await?;
        }
        Ok(Phase::Keys {
            cursor: String::new(),
        })
    }

    /// Looks at a page of the keys above the changed exceptions ([`Above`]).
    async fn above(&mut self) -> Result<Phase> {
        if std::mem::take(&mut self.ctx()?.above.too_many) {
            // Every key of the head, and in the expand phase every listed key below one: a key
            // the head lacks is below the one that covers it, or at or below a changed name.
            let (bundle, keyset) = (self.bundle.clone(), self.cx.keys.clone());
            let added = self
                .cx
                .db
                .read(move |c| {
                    keyset.build(c, &bundle, false).seed(Seed::All)?;
                    let counts = &keyset.registry().view(&bundle).counts;
                    Ok::<_, anyhow::Error>(counts.hot + counts.cold)
                })
                .await?;
            self.ctx()?.stats.changed_keys += added;
        }
        if self.ctx()?.above.names.is_empty() {
            return Ok(Phase::Expand(ExpandAt::default()));
        }
        let input = self.key_input()?;
        let limit = self.cx.compiler.step_rows(KEYS_PER_STEP);
        let ctx = self.ctx()?;
        let mut above = std::mem::take(&mut ctx.above);
        let mut ordered = match ctx.keys_src.take() {
            Some(src) => src,
            None => View::new(&input.entries, &input.spec, &input.runs)?.open_ordered()?,
        };
        let (above, ordered, added) = self
            .cx
            .db
            .read(move |c| {
                let added = above_pass(c, &input, &mut above, &mut ordered, limit)?;
                Ok::<_, anyhow::Error>((above, ordered, added))
            })
            .await?;
        let ctx = self.ctx()?;
        ctx.stats.changed_keys += added as u64;
        ctx.above = above;
        ctx.keys_src = Some(ordered);
        Ok(Phase::Above)
    }

    /// Adds descendants found by an expand step to the changed keys, but for those already among
    /// them: they are no change, and the cancellation scan asks whether there was any.
    async fn insert_descendants(&mut self, keys: Vec<String>) -> Result<()> {
        let bundle = self.bundle.clone();
        let keyset = self.cx.keys.clone();
        let fresh = self.ctx()?.mode == Mode::Fresh;
        let n = self
            .cx
            .db
            .read(move |c| {
                let build = keyset.build(c, &bundle, fresh);
                let mut new = Vec::new();
                for k in keys {
                    if !build.is_changed(&k)? {
                        new.push(k);
                    }
                }
                build.add_changed(&new)
            })
            .await?;
        self.ctx()?.stats.changed_keys += n as u64;
        Ok(())
    }

    /// What compiling and placing a key reads.
    fn key_input(&mut self) -> Result<KeyPass> {
        let bundle = self.bundle.clone();
        let entries = self.cx.entries.clone();
        let keyset = self.cx.keys.clone();
        let ancestor_cache_cap = self.cx.compiler.ancestor_cache_cap();
        let ctx = self.ctx()?;
        Ok(KeyPass {
            bundle,
            entries,
            keyset,
            spec: ctx.spec.clone(),
            runs: ctx.runs.clone(),
            wide: ctx.wide.clone(),
            seed: ctx.seed,
            mode: ctx.mode,
            hot_dir: ctx.hot_dir.clone(),
            cold_dir: ctx.cold_dir.clone(),
            cutoffs: ctx.state.tier.clone(),
            edge: ctx.spec.has_edge_bundle(),
            ancestor_cache_cap,
            suppressors: ctx.counts.suppressors,
        })
    }

    /// Compiles one chunk of changed keys (bundles.md §2 steps 1–3).
    async fn keys(&mut self, cursor: String) -> Result<Phase> {
        let bundle = self.bundle.clone();
        let entries = self.cx.entries.clone();
        let keyset = self.cx.keys.clone();
        let input = self.key_input()?;
        let cache_cap = input.ancestor_cache_cap;
        let ctx = self.ctx()?;
        let mut rich = ctx.rich.take().ok_or_else(|| anyhow!("rich builder missing"))?;
        let mut ordered = match ctx.keys_src.take() {
            Some(src) => src,
            None => View::new(&entries, &ctx.spec, &ctx.runs)?.open_ordered()?,
        };
        let mut ancestor_cache = std::mem::take(&mut ctx.ancestor_cache);
        let cur = cursor.clone();
        let (out, rich_back, ordered_back, cache_back) = self
            .cx
            .db
            .read(move |c| {
                let r = key_pass(c, &input, &cur, &mut rich, &mut ordered, &mut ancestor_cache);
                Ok::<_, anyhow::Error>((r, rich, ordered, ancestor_cache))
            })
            .await?;
        let ctx = self.ctx()?;
        ctx.rich = Some(rich_back);
        let out = out?;
        ctx.counts.badfiltered += out.counts.badfiltered;
        ctx.counts.entity_refused += out.counts.entity_refused;
        ctx.counts.unlinked += out.counts.unlinked;
        ctx.counts.suppressors = out.counts.suppressors;
        ctx.bad_rows += out.bad;
        ctx.stats.pruned += out.pruned;
        for o in &out.ops {
            match (o.old, o.new) {
                (None, Some(_)) => ctx.stats.keys_added += 1,
                (Some(_), None) => ctx.stats.keys_deleted += 1,
                (Some(a), Some(b)) => {
                    if a.0 != b.0 {
                        ctx.stats.moves += 1;
                    }
                    if a.2 != b.2 {
                        ctx.stats.keys_changed += 1;
                    }
                }
                (None, None) => {}
            }
        }
        let direct = ctx.mode == Mode::Fresh;
        let last = out.last.clone();
        let ops = out.ops;
        let local = out.local;
        // Only the build's work files are written: this holds no writer of `core.db`.
        self.cx
            .db
            .read(move |c| keyset.build(c, &bundle, direct).write(&ops))
            .await?;
        let ctx = self.ctx()?;
        match last {
            Some(k) => {
                let mut cache = cache_back;
                // Merge this chunk's computed states only after `build.write(&ops)` succeeds so
                // `ancestor_cache` never reflects uncommitted work.
                if cache_cap > 0 {
                    for (key, state) in local {
                        if cache.len() >= cache_cap && !cache.contains_key(&key) {
                            cache.clear();
                        }
                        cache.insert(key, state);
                    }
                }
                ctx.ancestor_cache = cache;
                ctx.keys_src = Some(ordered_back);
                Ok(Phase::Keys { cursor: k })
            }
            None => {
                // Done with Phase::Keys: drop persistent reader & ancestor cache to free RAM.
                drop(ordered_back);
                drop(cache_back);
                ctx.keys_src = None;
                ctx.ancestor_cache.clear();
                ctx.ancestor_cache.shrink_to_fit();
                Ok(Phase::Ips)
            }
        }
    }
}

/// Where expanding stands: the last changed key taken, and the scan of the one in progress.
#[derive(Clone, Debug, Default)]
pub struct ExpandAt {
    /// The last changed key taken (keys after it are still to look at).
    cursor: String,
    /// The changed key whose descendants are being scanned, and the last descendant found.
    root: Option<(String, String)>,
}

fn ancestor_covered(
    k: &str,
    found: &BTreeSet<String>,
    changed_cache: &mut HashMap<String, bool>,
    build: &impl BuildKeys,
) -> Result<bool> {
    let mut s = k;
    while let Some(i) = s.rfind('.') {
        s = &s[..i];
        if found.contains(s) {
            return Ok(true);
        }
        let is_ch = match changed_cache.get(s) {
            Some(&v) => v,
            None => {
                let v = build.is_changed(s)?;
                changed_cache.insert(s.to_string(), v);
                v
            }
        };
        if is_ch {
            return Ok(true);
        }
    }
    Ok(false)
}

/// One expand step: returns where to go on (`None`: done) and the descendants found.
fn expand_step(
    src: &mut OrderedEntries,
    dns_mask: &[bool],
    ip_mask: &[bool],
    build: &impl BuildKeys,
    mut at: ExpandAt,
) -> Result<(Option<ExpandAt>, Vec<String>)> {
    let mut found: BTreeSet<String> = BTreeSet::new();
    let mut changed_cache: HashMap<String, bool> = HashMap::new();
    let mut batch: VecDeque<String> = VecDeque::new();
    let mut next_page = Some(at.cursor.clone());
    let mut cut_short = false;
    let mut rows_left = DESCENDANT_ROWS_PER_STEP;
    let mut roots_left = DESCENDANTS_PER_STEP;
    while rows_left > 0 {
        let (root, from_key) = match at.root.take() {
            Some(r) => r,
            None => {
                if roots_left == 0 {
                    break;
                }
                if batch.is_empty() {
                    let Some(from) = next_page.take() else {
                        return Ok((None, found.into_iter().collect()));
                    };
                    at.cursor = from;
                    // A page that ended early walked far in the head: that is enough for a step.
                    if cut_short {
                        break;
                    }
                    let take = roots_left.min(EXPAND_BATCH);
                    let page = build.changed_after(&at.cursor, take)?;
                    cut_short = page.keys.len() < take;
                    next_page = page.next;
                    changed_cache.extend(page.keys.iter().map(|k| (k.clone(), true)));
                    batch.extend(page.keys);
                }
                let Some(k) = batch.pop_front() else { continue };
                at.cursor = k.clone();
                roots_left -= 1;
                // Below a changed key (or a descendant just added): covered by that key's scan.
                if ancestor_covered(&k, &found, &mut changed_cache, build)? {
                    continue;
                }
                (k.clone(), format!("{k}."))
            }
        };
        let hi = format!("{root}/");
        if OrderedEntries::needs_numeric_index(&hi, ip_mask)
            && !src.prepare_numeric_step(ip_mask, NUMERIC_PREPARE_PER_STEP)?
        {
            at.root = Some((root, from_key));
            break;
        }
        let limit = rows_left;
        let keys = src.keys_between_filtered(dns_mask, Some(ip_mask), &from_key, &hi, limit)?;
        let n = keys.len();
        let last = keys.last().cloned();
        found.extend(keys);
        rows_left -= n;
        if let Some(last) = last.filter(|_| n == limit) {
            // The budget ran out inside this key's scan: it goes on from here next step.
            at.root = Some((root, last));
            break;
        }
    }
    Ok((Some(at), found.into_iter().collect()))
}

/// One page entry the collect phase classifies.
enum Entry {
    Changed(source::Changed),
    Current {
        rule_type: RuleType,
        key: String,
        kind: String,
        flags: u16,
        value_json: String,
    },
}

impl Ctx {
    /// Notes what a changed exception of `feed`, or a `$badfilter` rule on one, reaches: the key to
    /// compile with those below it, and the keys above.
    fn exception_changed(&mut self, feed: &str, rule: &picket_rules::Rule) -> Option<String> {
        if super::broad::may_lift(rule) {
            self.touched.lifted.insert(feed.to_string());
        }
        // `@@||2001:db8::1^` exempts the address from the feed's ranges.
        self.touched.ip |=
            rule.key_kind() == picket_rules::Kind::Pattern && address_text(&rule.key).is_some();
        let name = anchor(rule)?;
        // The feed's own blocks at the name, above it and below it.
        let key = name.reversed();
        self.above.add(&key);
        // So does `@@://192.0.2.1^`, a name's exception.
        self.touched.ip |= name.as_str().parse::<std::net::Ipv4Addr>().is_ok();
        Some(key)
    }

    /// The domain keys of the bundle-wide rules (their rich rules follow the orders and the
    /// entity table, so every build recomputes them). A `$badfilter` rule's key is its target's,
    /// as [`source::touch`] gives it: a `$badfilter,dnsrewrite` rule compiles there as a rewrite.
    fn wide_keys(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .wide
            .orders
            .keys()
            .chain(self.wide.refused.iter())
            .filter_map(|o| source::touch(o.kind, &o.key, o.rule_type, o.flags, &o.value_json).key)
            .collect();
        v.extend(self.wide.entity_keys.iter().cloned());
        v.sort();
        v.dedup();
        v
    }
}

/// The digest of the bundle-wide inputs the last build used.
fn state_digest(row: &Option<store::BuildRow>) -> Option<String> {
    row.as_ref()?
        .stats
        .as_ref()?
        .get("wide_digest")?
        .as_str()
        .map(str::to_string)
}

/// Entity keys one step of the bundle-wide pass reads the rules of.
pub const WIDE_KEYS_PER_STEP: usize = 2_000;

/// Where the bundle-wide pass stands.
enum WideAt {
    /// Each feed's own exceptions ([`View::local_exceptions`]), and the rules with conditions that
    /// `rich.json` has no room for ([`super::rich_cut`]).
    Exceptions,
    /// The `$dnsrewrite` rules (at most [`MAX_WIDE_RULES`]).
    Rewrites,
    /// The keys of the `$denyallow` entity rules.
    Entities,
    /// The rules stored under the entity rules' keys, after this key (one can be empty).
    Keys(Option<String>),
    Done,
}

/// The bundle-wide inputs (urlfilter's rewrite orders and the entity table) read a bounded step at a
/// time: the rewrites, the entity rules, the rules stored under their keys a page per step, then the
/// expansion. The same inputs as one read of everything.
pub struct WidePass {
    at: WideAt,
    purpose: Action,
    local: Option<Arc<source::LocalByFeed>>,
    too_many: source::LeftOutExceptions,
    rich_cut: Option<source::OrderKey>,
    past_rich: BTreeMap<String, u64>,
    exact: bool,
    orders: HashMap<source::OrderKey, picket_rules::order::MatchOrder>,
    /// The rewrites, in bundle order.
    wanted: Vec<source::OrderKey>,
    /// The domain keys of the entity rules.
    keys: BTreeSet<String>,
    /// The keys they are stored under.
    stored: BTreeSet<String>,
    candidates: Vec<(source::OrderKey, picket_rules::rule::RichRule)>,
    /// The candidates' suppressor copies (counted apart from the key, pattern and IP passes',
    /// which copy the same suppressors again).
    copies: picket_rules::badfilter::SuppressorCopies,
}

impl WidePass {
    pub fn new(purpose: Action) -> WidePass {
        WidePass {
            at: WideAt::Exceptions,
            purpose,
            local: None,
            too_many: Default::default(),
            rich_cut: None,
            past_rich: BTreeMap::new(),
            exact: false,
            orders: HashMap::new(),
            wanted: Vec::new(),
            keys: BTreeSet::new(),
            stored: BTreeSet::new(),
            candidates: Vec::new(),
            copies: Default::default(),
        }
    }

    /// One step; the inputs and the rewrite rules the exact filing wants once done.
    async fn step(
        &mut self,
        cx: &BuildCx,
        ctx: &mut Ctx,
    ) -> Result<Option<(BundleWide, Vec<source::OrderKey>)>> {
        let (spec, runs) = (ctx.spec.clone(), ctx.runs.clone());
        let entries = cx.entries.clone();
        match std::mem::replace(&mut self.at, WideAt::Done) {
            WideAt::Exceptions => {
                let (local, cut, lost, bad) = cx
                    .db
                    .read(move |c| {
                        let mut bad = 0u64;
                        let view = View::new(&entries, &spec, &runs)?;
                        let l = view.local_exceptions(c, &mut bad)?;
                        let none = source::LocalByFeed::default();
                        let (own, cut) = match &l {
                            Some((own, _)) => (own, own.rich_cut.clone()),
                            None => (&none, rich_cut::find(&view, c, &none, &mut bad)?),
                        };
                        let lost = match &cut {
                            Some(cut) => rich_cut::lost(&view, c, own, cut, &mut bad)?,
                            None => rich_cut::Lost::default(),
                        };
                        Ok::<_, anyhow::Error>((l, cut, lost, bad))
                    })
                    .await?;
                ctx.bad_rows += bad;
                self.rich_cut = cut;
                self.past_rich = lost.by_feed;
                if let Some((local, too_many)) = local {
                    self.local = Some(Arc::new(local));
                    self.too_many = too_many;
                    self.too_many.past_rich = lost.exclusions;
                }
                self.at = WideAt::Rewrites;
            }
            WideAt::Rewrites => {
                let cut = self.rich_cut.clone();
                let (rewrites, cancellers, bad) = cx
                    .db
                    .read(move |c| {
                        let view = View::new(&entries, &spec, &runs)?;
                        let mut bad = 0u64;
                        let r = match view.rewrites(c, cut.as_ref(), MAX_WIDE_RULES, &mut bad)? {
                            // Their order is for what an edge answers. Without it only a warning is missing.
                            Err(_) if !view.spec.has_edge_bundle() => Vec::new(),
                            r => r.map_err(|n| anyhow!("more than {n} $dnsrewrite rules"))?,
                        };
                        let cancellers = super::guard::rewrite_cancellations(c, &view, &r)?;
                        Ok::<_, anyhow::Error>((r, cancellers, bad))
                    })
                    .await?;
                ctx.bad_rows += bad;
                ctx.findings.rewrite_cancellers = cancellers;
                self.exact = compile::rewrites_may_overlap(&rewrites);
                // urlfilter's exact filing needs the whole bundle in bundle order: the order
                // phase streams it in bounded steps ([`OrderPass`]); otherwise ranks among the
                // rewrites do.
                if self.exact {
                    self.wanted = rewrites.iter().map(|r| r.order.clone()).collect();
                } else {
                    self.orders = compile::rank_orders(&rewrites);
                }
                self.at = WideAt::Entities;
            }
            WideAt::Entities => {
                let cut = self.rich_cut.clone();
                let (keys, stored, bad) = cx
                    .db
                    .read(move |c| {
                        let view = View::new(&entries, &spec, &runs)?;
                        let mut bad = 0u64;
                        let (mut keys, mut stored) = (BTreeSet::new(), BTreeSet::new());
                        view.entity_rules(c, cut.as_ref(), &mut bad, |r| {
                            keys.extend(source::domain_key(&r.rule));
                            stored.insert(r.order.key);
                            ControlFlow::Continue(())
                        })?;
                        Ok::<_, anyhow::Error>((keys, stored, bad))
                    })
                    .await?;
                ctx.bad_rows += bad;
                self.keys = keys;
                self.stored = stored;
                self.at = WideAt::Keys(None);
            }
            WideAt::Keys(after) => {
                use std::ops::Bound::{Excluded, Unbounded};
                let page: Vec<String> = self
                    .stored
                    .range::<str, _>((after.as_deref().map_or(Unbounded, Excluded), Unbounded))
                    .take(cx.compiler.step_rows(WIDE_KEYS_PER_STEP))
                    .cloned()
                    .collect();
                let Some(last) = page.last().cloned() else {
                    return Ok(Some(self.finish()));
                };
                let mut copies = self.copies;
                let (cands, bad, copies) = cx
                    .db
                    .read(move |c| {
                        let view = View::new(&entries, &spec, &runs)?;
                        let mut bad = 0u64;
                        let mut work = usize::MAX;
                        let v =
                            compile::entity_candidates_at(&view, c, &page, &mut copies, &mut work, &mut bad)?;
                        Ok::<_, anyhow::Error>((v.unwrap_or_default(), bad, copies))
                    })
                    .await?;
                self.copies = copies;
                ctx.bad_rows += bad;
                let cut = self.rich_cut.as_ref();
                self.candidates.extend(
                    cands
                        .into_iter()
                        .filter(|(order, _)| cut.is_none_or(|cut| order < cut)),
                );
                self.at = WideAt::Keys(Some(last));
            }
            WideAt::Done => return Ok(Some(self.finish())),
        }
        Ok(None)
    }

    /// The expansion of the candidates' entities within the cap, and the inputs.
    fn finish(&mut self) -> (BundleWide, Vec<source::OrderKey>) {
        let mut candidates = std::mem::take(&mut self.candidates);
        let (entities, refused) = compile::expand_entities(crate::psl::rules_list(), &mut candidates);
        (
            BundleWide {
                purpose: self.purpose,
                local: self.local.take(),
                too_many: std::mem::take(&mut self.too_many),
                orders: std::mem::take(&mut self.orders),
                exact_orders: self.exact,
                entities,
                refused,
                rich_cut: self.rich_cut.take(),
                past_rich: std::mem::take(&mut self.past_rich),
                entity_keys: std::mem::take(&mut self.keys).into_iter().collect(),
            },
            std::mem::take(&mut self.wanted),
        )
    }
}

/// The stored orders of the bundle's rewrites from urlfilter's exact filing (#153 §6.6): each
/// keeps its filing slice and takes its rank among the rewrites in bundle order as its `seq`
/// ([`picket_rules::order::ranked`], as picket-bundle's `compile_rules` does), so a block-only
/// edit above a rewrite leaves its order, and the head's `answers_digest`, unchanged.
fn ranked_orders(
    wanted: Vec<source::OrderKey>,
    filed: &HashMap<source::OrderKey, picket_rules::order::MatchOrder>,
) -> HashMap<source::OrderKey, picket_rules::order::MatchOrder> {
    let orders: Vec<Option<picket_rules::order::MatchOrder>> =
        wanted.iter().map(|k| filed.get(k).copied()).collect();
    wanted
        .into_iter()
        .zip(picket_rules::order::ranked(&orders))
        .collect()
}

/// The digest of everything the bundle-wide inputs decide.
fn wide_digest(w: &BundleWide) -> String {
    let mut d: Vec<String> = w.orders.iter().map(|(k, o)| format!("{k:?}={o:?}")).collect();
    d.sort();
    let mut r: Vec<String> = w.refused.iter().map(|k| format!("{k:?}")).collect();
    r.sort();
    let ent = serde_json::to_string(&w.entities).unwrap_or_default();
    picket_api::ids::object_id(format!("{}|{d:?}|{r:?}|{ent}", w.exact_orders).as_bytes())
}

/// urlfilter's exact filing of the bundle's rules (rules.md §3–§4), streamed in bundle order a page
/// per step (core.md §3): the filer's state carries over between steps, and the orders of the
/// `$dnsrewrite` rules are kept, then stored as ranks ([`ranked_orders`]). The same result as one
/// pass over the whole bundle.
pub struct OrderPass {
    filer: picket_rules::order::OrderFiler,
    /// The rewrites, in bundle order.
    wanted: Vec<source::OrderKey>,
    /// Those not yet filed.
    left: HashSet<source::OrderKey>,
    orders: HashMap<source::OrderKey, picket_rules::order::MatchOrder>,
    /// The member feed being read (index into the view's feeds) and its active stream.
    feed: usize,
    stream: Option<OrderStream>,
    wide: BundleWide,
}

/// The key pass's inputs (owned: it runs on a read connection's thread).
struct KeyPass {
    bundle: String,
    entries: crate::entries::Entries,
    keyset: Keys,
    spec: Spec,
    runs: Runs,
    wide: Arc<BundleWide>,
    seed: u64,
    mode: Mode,
    hot_dir: ShardDir,
    cold_dir: Option<ShardDir>,
    cutoffs: Option<store::TierCutoffs>,
    edge: bool,
    ancestor_cache_cap: usize,
    /// The build's suppressor copies so far.
    suppressors: picket_rules::badfilter::SuppressorCopies,
}

#[derive(Default)]
struct KeyPassOut {
    ops: Vec<Op>,
    /// The key the next chunk starts after (`None`: the pass is done).
    last: Option<String>,
    /// Kept `(part, flags)` computed for this chunk's keys: their descendants later in the chunk
    /// read them here. Merged into `Ctx::ancestor_cache` only after `build.write(&ops)` succeeds.
    local: HashMap<String, Option<(Part, Flags)>>,
    counts: CompileCounts,
    bad: u64,
    pruned: u64,
}

/// Compiles the chunk of changed keys after `cursor` (sorted, so a key's ancestors come before
/// it): each key's merged value, its part, subsumption pruning against its ancestors' new kept
/// state, and an op where its (part, value), tier or rank changes.
fn key_pass(
    c: &rusqlite::Connection,
    p: &KeyPass,
    cursor: &str,
    rich: &mut RichBuilder,
    ordered: &mut OrderedEntries,
    ancestor_cache: &mut HashMap<String, Option<(Part, Flags)>>,
) -> Result<KeyPassOut> {
    let build = p.keyset.build(c, &p.bundle, p.mode == Mode::Fresh);
    let head = p.keyset.head(c, &p.bundle);
    let page = build.changed_after(cursor, KEYS_PER_STEP)?;
    let placer = Placer::new(c, p, &build)?;
    let mut out = KeyPassOut {
        ops: Vec::new(),
        last: page.next,
        local: HashMap::new(),
        counts: CompileCounts {
            suppressors: p.suppressors,
            ..CompileCounts::default()
        },
        bad: 0,
        pruned: 0,
    };
    let mut hits = None;
    for (i, key) in page.keys.into_iter().enumerate() {
        if i.is_multiple_of(super::tier::HITS_PER_READ) {
            // The last one ends first.
            drop(hits.take());
            hits = Some(c.unchecked_transaction()?);
        }
        if !picket_bundle::delta::valid_key(key.as_bytes()) {
            out.bad += 1;
            continue;
        }
        let old = if p.mode == Mode::Fresh {
            None
        } else {
            head.get(&key)?
        };
        let hash = KeyHash::of(p.seed, key.as_bytes());
        let new = placer
            .place(&key, hash, ordered, ancestor_cache, &mut out)?
            .map(|k| {
                let value = if k.kv.rich.is_empty() {
                    picket_bundle::Value::flags_only(k.kv.flags)
                } else {
                    picket_bundle::Value::new(k.kv.flags | Flags::HAS_RICH, rich.set(&k.kv.rich))
                };
                (k.part, value.0, k.tier, k.rank_at)
            });
        let shard_for = |part: Part| -> u32 {
            if !p.edge {
                0
            } else if p.mode == Mode::Fresh {
                PROVISIONAL + u32::from(hash.dir_index())
            } else {
                match part {
                    Part::Hot => p.hot_dir.shard_of(hash),
                    Part::Cold => p.cold_dir.as_ref().map_or(0, |d| d.shard_of(hash)),
                }
            }
        };
        let new_state = new.as_ref().map(|(pt, v, _, _)| {
            // A key keeping its part keeps its shard (the directory only changes in a plan).
            let shard = match &old {
                Some(o) if o.part == *pt => o.shard,
                _ => shard_for(*pt),
            };
            (*pt, shard, *v)
        });
        let old_state = old.as_ref().map(|o| (o.part, o.shard, o.value));
        let (tier, rank_at) = new
            .as_ref()
            .map(|(_, _, t, r)| (t.clone(), r.clone()))
            .unwrap_or((None, None));
        let meta_changed = old
            .as_ref()
            .is_some_and(|o| o.tier != tier || o.rank_at != rank_at);
        if old_state != new_state || meta_changed {
            out.ops.push(Op {
                key: key.clone(),
                hash128: hash.0.to_be_bytes(),
                old: old_state,
                new: new_state,
                tier,
                rank_at,
            });
        }
    }
    Ok(out)
}

/// A key the build keeps: its merged value and its part, with its tier and rank time.
struct PlacedKey {
    kv: KeyValue,
    part: Part,
    tier: Option<String>,
    rank_at: Option<String>,
}

/// Compiles, places and prunes one key at a time.
struct Placer<'a, B> {
    c: &'a rusqlite::Connection,
    p: &'a KeyPass,
    build: &'a B,
    view: View<'a>,
    tiers: HashMap<&'a str, Tier>,
}

impl<'a, B: BuildKeys> Placer<'a, B> {
    fn new(c: &'a rusqlite::Connection, p: &'a KeyPass, build: &'a B) -> Result<Self> {
        Ok(Placer {
            c,
            p,
            build,
            view: View::new(&p.entries, &p.spec, &p.runs)?,
            tiers: p.spec.members.iter().map(|m| (m.feed.as_str(), m.tier)).collect(),
        })
    }

    /// `key` as the build leaves it, noted in `out.local`; `None` when no rule of it takes part or
    /// its ancestors cover it. They must have been placed before it.
    fn place(
        &self,
        key: &str,
        hash: KeyHash,
        ordered: &mut OrderedEntries,
        ancestor_cache: &mut HashMap<String, Option<(Part, Flags)>>,
        out: &mut KeyPassOut,
    ) -> Result<Option<PlacedKey>> {
        let p = self.p;
        let rows = self.view.key_rules_ordered(ordered, key, &mut out.bad)?;
        let mut new = None;
        if let Some(kv) = compile::compile_key(&p.wide, &rows, &mut out.counts)? {
            let (part, tier, rank_at) = super::tier::place(
                self.c,
                &p.bundle,
                &p.spec,
                p.cutoffs.as_ref(),
                &kv,
                &rows,
                &self.tiers,
                p.wide.local.as_deref(),
                hash,
            )?;
            let (part, tier, rank_at) = match part {
                Part::Cold if super::tier::is_public_suffix(key) => (Part::Hot, None, None),
                part => (part, tier, rank_at),
            };
            // Ancestors' kept state (bundles.md §2 subsumption pruning).
            let mut ancestors: Vec<(Flags, Part)> = Vec::new();
            let mut s = key;
            while let Some(i) = s.rfind('.') {
                s = &s[..i];
                if let Some(st) =
                    ancestor_state(self.build, &out.local, ancestor_cache, p.ancestor_cache_cap, s)?
                {
                    ancestors.push((st.1, st.0));
                }
            }
            if is_subsumed(kv.flags, covering_subs(part, &ancestors)) {
                out.pruned += 1;
            } else {
                new = Some(PlacedKey {
                    kv,
                    part,
                    tier,
                    rank_at,
                });
            }
        }
        out.local
            .insert(key.to_string(), new.as_ref().map(|k| (k.part, k.kv.flags)));
        Ok(new)
    }
}

/// Looks at up to `limit` of the names above the changed exceptions: a key that no longer covers
/// what it did joins the changed keys, for the expand phase to add those below it; one whose value
/// alone may change waits in [`Above::alone`]. Returns how many joined.
fn above_pass(
    c: &rusqlite::Connection,
    p: &KeyPass,
    above: &mut Above,
    ordered: &mut OrderedEntries,
    limit: usize,
) -> Result<usize> {
    let build = p.keyset.build(c, &p.bundle, false);
    let head = p.keyset.head(c, &p.bundle);
    let placer = Placer::new(c, p, &build)?;
    // Only the states count: the key pass compiles these keys again, and counts them.
    let mut out = KeyPassOut {
        local: std::mem::take(&mut above.kept),
        ..KeyPassOut::default()
    };
    let mut wider: BTreeSet<String> = BTreeSet::new();
    let mut changed: HashMap<String, bool> = HashMap::new();
    let covers = |s: Option<(Part, Flags)>| s.map(|(p, f)| (p, f.subs())).filter(|(_, f)| !f.is_empty());
    for _ in 0..limit {
        let Some(key) = above.names.pop_first() else { break };
        // A changed key, or one below a changed key, is compiled with all below it as it is.
        if build.is_changed(&key)? || ancestor_covered(&key, &wider, &mut changed, &build)? {
            continue;
        }
        let old = head.get(&key)?;
        let hash = KeyHash::of(p.seed, key.as_bytes());
        let new = placer
            .place(&key, hash, ordered, &mut HashMap::new(), &mut out)?
            .map(|k| (k.part, k.kv.flags));
        let was = old.map(|o| (o.part, picket_bundle::Value::from_stored(o.value).flags()));
        if covers(was) != covers(new) {
            wider.insert(key);
        } else if was != new
            || [was, new]
                .iter()
                .flatten()
                .any(|(_, f)| f.contains(Flags::HAS_RICH))
        {
            // A plain block carries no exclusion: with the same flags it is as it was.
            above.alone.push(key);
        }
    }
    above.kept = out.local;
    build.add_changed(&wider.into_iter().collect::<Vec<_>>())
}

/// An ancestor's new kept (part, flags): this chunk's result, else the committed ancestor cache,
/// else the build's op / unchanged compiled state (cached up to `cache_cap`).
fn ancestor_state(
    build: &impl BuildKeys,
    local: &HashMap<String, Option<(Part, Flags)>>,
    cache: &mut HashMap<String, Option<(Part, Flags)>>,
    cache_cap: usize,
    key: &str,
) -> Result<Option<(Part, Flags)>> {
    if let Some(s) = local.get(key) {
        return Ok(*s);
    }
    if let Some(s) = cache.get(key) {
        return Ok(*s);
    }
    let state = build
        .kept(key)?
        .map(|(part, v)| (part, picket_bundle::Value::from_stored(v).flags()));
    if cache_cap > 0 {
        if cache.len() >= cache_cap {
            cache.clear();
        }
        cache.insert(key.to_string(), state);
    }
    Ok(state)
}

impl HeavyJob for BuildJob {
    fn kind(&self) -> &str {
        super::JOB_KIND
    }

    fn target(&self) -> &str {
        &self.bundle
    }

    fn large(&self) -> Option<Priority> {
        self.large.then_some(Priority::P2)
    }

    /// Once set up, the build reads its feeds at the runs it pinned, and another bundle's build
    /// has work of its own.
    fn lets_small_jobs_in(&self) -> bool {
        self.ctx.is_some()
    }

    fn runs_beside(&self) -> bool {
        true
    }

    fn step(&mut self) -> BoxFuture<'_, Result<Step>> {
        Box::pin(async move {
            // A panicking step is a failed build: its failure is recorded, raised and retried as
            // any other's, rather than the lane dropping the job with the bundle's status as it
            // was.
            match unwind_as_error(self.run_step()).await {
                Ok(s) => Ok(s),
                // A step that failed because the bundle was deleted meanwhile, or created again
                // (its retirement took the work rows): it retires, raising nothing and retrying
                // nothing (#168).
                Err(e) if self.ctx.is_some() && !self.same_bundle().await => {
                    tracing::info!(bundle = %self.bundle, error = %format!("{e:#}"), "a build step failed after its bundle was deleted");
                    let incarnation = self.ctx.take().map(|c| c.incarnation);
                    self.phase = Phase::Done;
                    super::retire(&self.cx, &self.bundle, incarnation).await?;
                    Ok(Step::Done)
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    tracing::warn!(bundle = %self.bundle, error = %msg, "bundle build failed; the previous version stays");
                    super::fail(&self.cx, &self.bundle, &msg, self.incarnation, self.ranks).await;
                    self.ctx = None;
                    self.phase = Phase::Done;
                    Ok(Step::Done)
                }
            }
        })
    }
}

/// `f`'s result, with a panic inside it as an error.
async fn unwind_as_error<T>(f: impl std::future::Future<Output = Result<T>>) -> Result<T> {
    use futures_util::FutureExt;
    match std::panic::AssertUnwindSafe(f).catch_unwind().await {
        Ok(r) => r,
        Err(p) => {
            let what = p
                .downcast_ref::<&str>()
                .map(|s| (*s).to_string())
                .or_else(|| p.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "no message".into());
            Err(anyhow!("the build panicked: {what}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_panic_in_a_step_is_an_error() {
        let ok: Result<u8> = unwind_as_error(async { Ok(1) }).await;
        assert_eq!(ok.unwrap(), 1);
        let failed: Result<u8> = unwind_as_error(async { Err(anyhow!("plain")) }).await;
        assert_eq!(failed.unwrap_err().to_string(), "plain");
        let panicked: Result<u8> = unwind_as_error(async { panic!("boom {}", 7) }).await;
        assert_eq!(panicked.unwrap_err().to_string(), "the build panicked: boom 7");
    }
}
