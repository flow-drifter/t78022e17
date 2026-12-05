//! One bundle build (bundles.md §2), a heavy-lane job run in bounded steps (core.md §3: P0 for an
//! incremental build, re-checking the queue between steps so other jobs run between them).
//!
//! | Phase | Step(s) |
//! |---|---|
//! | setup | definition, snapshot runs, mode, previous head, bundle-wide inputs (rewrite ranks, entities) |
//! | order | urlfilter's exact filing when two rewrites can match one query: the bundle in bundle order, a page per step ([`OrderPass`]) |
//! | collect | the changed entries' keys (or every key) into the build's changed keys ([`super::keyset::BuildKeys`]), guardrail checks |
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
//! (#153 step 0); without one (a config restore, a lost head blob, a bundle created again under
//! its id) a fresh build plans from the newest head `bundle_versions` still keeps, such as one an
//! edge runs, with the highest counters of the kept heads (`layout_seed`). *Full* (a definition
//! change, or a member feed whose store was rebuilt since the last build, so its changes since
//! then cannot be read): every key of the old and new state, diffed like an incremental build. *Incremental*:
//! the keys the member feeds' runs since the last build changed, plus their listed descendants,
//! the keys of the bundle-wide rules (rewrites, entities) and pending hit promotions.
//!
//! **Snapshot reads.** Each feed is read at the run the setup took ([`super::spec::snapshot`]), so
//! a feed run that lands between steps doesn't show; its dirty mark builds the bundle again
//! afterwards. Work tables are scratch: a restart empties them and re-derives the build
//! (README §2 Restarts).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use anyhow::{Result, anyhow};
use picket_bundle::Head;
use picket_bundle::hash::{KeyHash, bundle_hash_seed};
use picket_bundle::rich::RichBuilder;
use picket_bundle::shard_dir::ShardDir;
use picket_rules::compile::{Part, covering_subs, is_subsumed};
use picket_rules::{Flags, RuleType};

use super::compile::{self, Action, BundleWide, CompileCounts};
use super::guard::Findings;
use super::keyset::{BuildKeys, KeySet, Keys, Op, Seed};
use super::source::{self, View};
use super::spec::{self, Runs, Spec};
use super::store::{self, BuildState};
use crate::config::model::Tier;
use crate::entries::EntrySource;
use crate::scheduler::{BoxFuture, HeavyJob, Step};
use crate::state::SharedState;

/// Keys compiled per step.
pub const KEYS_PER_STEP: usize = 10_000;
/// Descendant keys one expand step reads from the feeds (core.md §3: bounded steps).
pub const DESCENDANT_ROWS_PER_STEP: usize = 20_000;
/// Entries read per collect step.
pub const ENTRIES_PER_STEP: usize = 20_000;
/// Changed keys whose descendants one expand step looks for (at most).
pub const DESCENDANTS_PER_STEP: usize = 5_000;
/// The most pattern rules a bundle compiles (the `patterns.bin` reader's cap).
pub const MAX_PATTERN_RULES: usize = picket_bundle::patterns::MAX_ENTRIES;
/// The most IP rules a bundle folds in one build (README §2 Bounded; ~64 B each in RAM).
pub const MAX_IP_RULES: usize = 2_000_000;
/// Rows one step of urlfilter's exact filing reads (core.md §3: bounded steps).
pub const ORDER_ROWS_PER_STEP: usize = 100_000;
/// The most `$dnsrewrite` or entity rules read for the bundle-wide pass.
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
#[derive(Clone, Copy, Debug, Default)]
pub struct Touched {
    pub pattern: bool,
    /// An exception pattern was added ([`picket_rules::badfilter::is_pattern_exception`]): the
    /// cross-feed scan checks it against every key, not only the changed ones.
    pub pattern_exception: bool,
    pub ip: bool,
    pub browser: bool,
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
/// A config restore drops the build rows but keeps the heads edges run or are pinned to, with
/// their blobs, and `retire` keeps versions until retention ages them out. Numbering from 1 would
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

/// What a build requests besides its feeds (the runtime merges requests while one waits).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Request {
    pub reasons: BTreeSet<String>,
    /// Re-rank auto keys (bundles.md §2 Tiering).
    pub rerank: bool,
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
        self.force |= o.force;
        self.compact.extend(o.compact);
    }
}

/// Everything a build carries between steps.
pub struct Ctx {
    /// The restore generation when the setup read the feeds (core.md §2 "the old state until it
    /// completes, then only the new one"): once a config restore commits, the build stops, and
    /// its commit writes nothing ([`crate::config::export::RestoreGate`]).
    pub generation: u64,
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
    pub mode: Mode,
    pub prev: Option<Prev>,
    pub seed: u64,
    pub now: String,
    pub wide: Arc<BundleWide>,
    pub wide_digest: String,
    pub wide_changed: bool,
    pub rich: Option<RichBuilder>,
    pub state: BuildState,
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
    pub ip_load: super::ipfold::LoadAt,
    pub ip_fold: Option<super::ipfold::IpFold>,
    /// The patterns pass while it runs.
    pub pattern_pass: Option<super::assemble::PatternPass>,
    pub patterns: Option<super::assemble::PatternOutcome>,
    pub assembly: Option<super::assemble::Assembly>,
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
    state: SharedState,
    bundle: String,
    phase: Phase,
    ctx: Option<Box<Ctx>>,
    started: std::time::Instant,
    /// Holds the bundle's "building" mark; dropping it (end, failure, panic) clears it.
    guard: Option<super::RunGuard>,
}

impl BuildJob {
    pub fn new(state: SharedState, bundle: &str) -> Self {
        Self {
            state,
            bundle: bundle.to_string(),
            phase: Phase::Setup,
            ctx: None,
            started: std::time::Instant::now(),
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
        if let Some(ctx) = self.ctx.as_deref()
            && !self.state.restore.is_current(ctx.generation)
        {
            self.restored().await?;
            return Ok(Step::Done);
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
            Phase::Collect(at) => self.collect(at).await?,
            Phase::Expand(at) => self.expand(at).await?,
            Phase::Keys { cursor } => self.keys(cursor).await?,
            Phase::Ips => {
                let st = self.state.clone();
                let ctx = self.ctx()?;
                if !super::assemble::ips_needed(ctx) {
                    ctx.ips = Some(super::assemble::IpOutcome::default());
                    Phase::Patterns
                } else if super::ipfold::load_step(&st, ctx).await? {
                    let f = super::ipfold::IpFold::new(ctx);
                    ctx.ip_fold = Some(f);
                    Phase::IpFold
                } else {
                    Phase::Ips
                }
            }
            Phase::IpFold => {
                let st = self.state.clone();
                if super::ipfold::fold_step(&st, self.ctx()?).await? {
                    Phase::Patterns
                } else {
                    Phase::IpFold
                }
            }
            Phase::Patterns => {
                let st = self.state.clone();
                if super::assemble::patterns_step(&st, self.ctx()?).await? {
                    Phase::Cancellations
                } else {
                    Phase::Patterns
                }
            }
            Phase::Cancellations => {
                let st = self.state.clone();
                if super::guard::cancellations_step(&st, self.ctx()?).await? {
                    Phase::Warnings
                } else {
                    Phase::Cancellations
                }
            }
            Phase::Warnings => {
                let state = self.state.clone();
                if !self.ctx()?.warn_started {
                    let check = super::warn::WarnCheck::new(&state, self.ctx()?).await?;
                    let ctx = self.ctx()?;
                    ctx.warn = check;
                    ctx.warn_started = true;
                }
                if !super::warn::check_step(&state, self.ctx()?).await? {
                    Phase::Warnings
                } else {
                    // Compilation, cancellations and warning checks have finished reading the
                    // changed-key set; release any spilled changed-key files for every bundle
                    // kind (edge, warn, reference) before base assembly and commit.
                    let b = self.bundle.clone();
                    let fresh = self.ctx()?.mode == Mode::Fresh;
                    let keyset = state.keys.clone();
                    state
                        .db
                        .read(move |c| {
                            keyset.build(c, &b, fresh).release_changed();
                            Ok::<_, anyhow::Error>(())
                        })
                        .await?;
                    if self.ctx()?.spec.has_edge_bundle() {
                        Phase::Assemble(super::assemble::Stage::Plan)
                    } else {
                        Phase::Commit
                    }
                }
            }
            Phase::Assemble(stage) => {
                let state = self.state.clone();
                match super::assemble::step(&state, self.ctx()?, stage).await? {
                    Some(next) => Phase::Assemble(next),
                    None => Phase::Commit,
                }
            }
            Phase::Commit => {
                let ctx = self.ctx.take().ok_or_else(|| anyhow!("build context missing"))?;
                super::commit::commit(&self.state, &self.bundle, *ctx, self.started).await?;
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

    /// True while the bundle is defined (also when the model can't be read: a failure is then
    /// recorded as one).
    /// True while the bundle this build set up for is still defined: not deleted, nor created
    /// again with its id since (#168). True when it can't be read.
    async fn same_bundle(&self) -> bool {
        let Some(incarnation) = self.ctx.as_deref().map(|c| c.incarnation) else {
            return true;
        };
        let b = self.bundle.clone();
        self.state
            .db
            .read(move |c| Ok::<_, anyhow::Error>(store::incarnation(c, &b)?))
            .await
            .map_or(true, |now| now == Some(incarnation))
    }

    /// A config restore committed since the setup (core.md §2): the build read pre-restore
    /// entries, so it ends without a commit, its work rows go, and the bundle builds again from
    /// the restored state once this build's mark is cleared.
    async fn restored(&mut self) -> Result<()> {
        self.ctx = None;
        self.phase = Phase::Done;
        let bundle = self.bundle.clone();
        let cleared = self
            .state
            .db
            .write(move |c| Ok::<_, anyhow::Error>(store::clear_work(c, &bundle)?))
            .await;
        // The work file goes whether or not its rows in `core.db` could be cleared.
        self.state.keys.end_build(&self.bundle);
        cleared?;
        tracing::info!(bundle = %self.bundle, "bundle build ended by a config restore; it builds again");
        super::rebuild_after_restore(&self.state, &self.bundle);
        Ok(())
    }

    /// Reads the definition, snapshot and previous state; decides the mode. `None`: nothing to
    /// build (or another build of the bundle runs: it takes the request when it ends).
    async fn setup(&mut self) -> Result<Option<Phase>> {
        let Some(mut guard) = self.state.compiler.begin(&self.bundle) else {
            // No event: the build running now announces how it ends, and its end resubmits the
            // requests made meanwhile, whose build announces its own.
            return Ok(None);
        };
        // Taken before anything is read: a restore committing from here on ends the build.
        let generation = self.state.restore.generation();
        guard.attach(&self.state);
        self.guard = Some(guard);
        let request = self.state.compiler.take_request(&self.bundle);
        if let Some(error) = self.state.compiler.take_injected_failure(&self.bundle) {
            anyhow::bail!(error);
        }
        let model = self.state.config.model().await?;
        let Some(def) = model.bundles.get(&self.bundle).cloned() else {
            // Deleted: its rows go (versions age out with retention).
            super::retire(&self.state, &self.bundle).await?;
            return Ok(None);
        };
        // A proposed split (a tier or `hot_max_mib` change) waits for its dry run (bundles.md §2
        // Tiering): meanwhile the build applies the split the bundle's builds last applied.
        let spec = super::tier::effective_spec(&self.state, Spec::of(&def, &model)).await?;
        let bundle = self.bundle.clone();
        let dd = self.state.data_dir.clone();
        let spec2 = spec.clone();
        let entries = self.state.entries.clone();
        let read = self
            .state
            .db
            .read(move |c| {
                let Some(incarnation) = store::incarnation(c, &bundle)? else {
                    return Ok::<_, anyhow::Error>(None);
                };
                let snapshot = spec::snapshot(&entries, &spec2);
                let row = store::build_row(c, &bundle)?;
                let prev = match row.as_ref().and_then(|r| r.head_id.clone()) {
                    Some(h) => match store::read_head(c, &dd, &h)? {
                        Some((head, _)) => {
                            let rich_id = head.segment(picket_bundle::head::RICH).unwrap_or("").to_string();
                            let rich_bytes = crate::blobs::read(c, &dd, &rich_id)?.unwrap_or_default();
                            let override_index =
                                match row.as_ref().and_then(|r| r.state.override_index.as_ref()) {
                                    Some(id) => crate::blobs::read(c, &dd, id)?,
                                    None => None,
                                };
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
                Ok(Some((snapshot, row, prev, seed_head, incarnation)))
            })
            .await?;
        let Some((crate::entries::Snapshot { runs, pin }, row, prev, seed_head, incarnation)) = read else {
            // Deleted since the model was read: as above.
            super::retire(&self.state, &self.bundle).await?;
            return Ok(None);
        };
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
        // A damaged key set (decision 0003, Start-up): the build compiles every key again and
        // writes every shard as a new base, which edges take as any new version. Nothing on its
        // way reads the damaged files, which stay the view until its commit when a read or the
        // scrub found the damage: not the pending promotions (a fresh build places every key
        // again), nor a re-rank, which waits for a build after this one (the commit asks for
        // one when the hot part is past `hot_max_mib`, and the daily one comes anyway).
        let damaged = self.state.keys.damage(&self.bundle);
        let mut request = request;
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
            .all(|(feed, run)| self.state.entries.replayable(feed, *run));
        // An edge bundle's head without its side index (#153 §6.7: none recorded yet, or its blob
        // gone) can't give the build its `overrides.bin` and `answers_digest` from the changes
        // alone: the build stages every key again.
        let no_index = spec.has_edge_bundle() && prev.as_ref().is_some_and(|p| p.override_index.is_none());
        if no_index && has_state {
            tracing::info!(bundle = %self.bundle, "the bundle's side index is missing; this build is a fresh one");
        }
        let mode = if !has_state || damaged.is_some() || no_index {
            Mode::Fresh
        } else if old_hash != spec.def_hash || !replayable {
            Mode::Full
        } else {
            Mode::Incremental
        };
        if mode == Mode::Incremental
            && runs == old_runs
            && !request.force
            && !request.rerank
            && request.compact.is_empty()
            && row.as_ref().is_some_and(|r| r.status == "ok")
            && !(spec.can_promote()
                && super::tier::pending_promotions(&self.state, &self.bundle, &state).await?)
        {
            tracing::debug!(bundle = %self.bundle, "bundle up to date");
            self.state.compiler.announce(super::BuildEvent::UpToDate {
                bundle: self.bundle.clone(),
            });
            return Ok(None);
        }
        let mut state = state;
        let rerank = if request.rerank && spec.cold_capable() {
            super::tier::Rerank::new(&spec)
        } else {
            None
        };
        if request.rerank && spec.cold_capable() && rerank.is_none() {
            // No `hot_max_mib` any more: no cutoffs.
            state.tier = None;
        }
        // The bundle-wide inputs (rewrite orders, the entity table) are read in the wide phase;
        // the exact orders follow in the order phase.
        let last_digest = state_digest(&row);
        let rich = match (&prev, mode) {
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
        let now = self.state.compiler.now(&self.state.clock);
        let purpose = Action(spec.rules_action());
        self.ctx = Some(Box::new(Ctx {
            generation,
            incarnation,
            last_digest,
            order: None,
            rerank,
            wide_pass: Some(WidePass::new(purpose)),
            spec,
            runs,
            pin,
            old_runs,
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
            ip_load: super::ipfold::LoadAt::default(),
            ip_fold: None,
            pattern_pass: None,
            patterns: None,
            assembly: None,
        }));
        let bundle = self.bundle.clone();
        // The work a build before this one left goes: this one starts empty.
        self.state.keys.end_build(&self.bundle);
        self.state
            .db
            .write(move |c| Ok::<_, anyhow::Error>(store::clear_work(c, &bundle)?))
            .await?;
        Ok(Some(if self.ctx()?.rerank.is_some() {
            Phase::Rank
        } else {
            Phase::Wide
        }))
    }

    /// One re-rank step; at its end the new cutoffs place this build's keys.
    async fn rank(&mut self) -> Result<Phase> {
        let st = self.state.clone();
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
        let st = self.state.clone();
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
        ctx.order = wide.exact_orders.then(|| OrderPass {
            filer: picket_rules::order::OrderFiler::default(),
            wanted,
            orders: HashMap::new(),
            feed: 0,
            cursor: None,
            wide: wide.clone(),
        });
        ctx.wide = Arc::new(wide);
        Ok(if ctx.order.is_some() {
            Phase::Order
        } else {
            Phase::Collect(CollectAt::start())
        })
    }

    /// One page of urlfilter's exact filing ([`OrderPass`]); at the end the orders join the
    /// bundle-wide inputs.
    async fn order(&mut self) -> Result<Phase> {
        let ctx = self.ctx()?;
        let mut pass = ctx.order.take().ok_or_else(|| anyhow!("order pass missing"))?;
        let (spec, runs) = (ctx.spec.clone(), ctx.runs.clone());
        let (feed, cursor) = (pass.feed, pass.cursor.clone());
        let page_rows = self.state.compiler.order_rows().unwrap_or(ORDER_ROWS_PER_STEP);
        let entries = self.state.entries.clone();
        let page = self
            .state
            .db
            .read(move |c| {
                let view = View::with_browser(&entries, &spec, &runs);
                let Some((f, _)) = view.feeds().nth(feed) else {
                    return Ok::<_, anyhow::Error>(None);
                };
                let mut bad = 0u64;
                let (rows, next) = view.order_page(c, f, cursor.as_ref(), page_rows, &mut bad)?;
                Ok(Some((rows, next, bad)))
            })
            .await?;
        let ctx = self.ctx()?;
        match page {
            Some((rows, next, bad)) => {
                ctx.bad_rows += bad;
                for row in &rows {
                    let o = pass.filer.push(&row.rule);
                    if pass.wanted.contains(&row.order)
                        && let Some(o) = o
                    {
                        pass.orders.insert(row.order.clone(), o);
                    }
                }
                match next {
                    Some(c) => pass.cursor = Some(c),
                    None => {
                        pass.feed += 1;
                        pass.cursor = None;
                    }
                }
                ctx.order = Some(pass);
                Ok(Phase::Order)
            }
            None => {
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
        let keyset = self.state.keys.clone();
        let ctx = self.ctx()?;
        if !at.extras {
            // Bundle-wide keys (rewrites, entities), promotions, and in a full build the old
            // state's keys.
            let keys: Vec<String> = ctx.wide_keys();
            let mode = ctx.mode;
            let promotions = ctx.spec.can_promote();
            let rerank = ctx.request.rerank && ctx.spec.cold_capable();
            let last = ctx.state.last_build_at.clone();
            // The work file takes the keys; `core.db` is only read (the hits), so this holds no
            // writer while a full build walks the whole head.
            self.state
                .db
                .read(move |c| {
                    let build = keyset.build(c, &bundle, mode == Mode::Fresh);
                    build.add_changed(&keys)?;
                    if mode == Mode::Full {
                        build.seed(Seed::All)?;
                    }
                    // Cold auto keys hit since the last build (promotions).
                    if promotions && mode == Mode::Incremental {
                        build.seed(Seed::ColdHitAfter(last.as_deref().unwrap_or("")))?;
                    }
                    // New cutoffs: every auto key may change part (its
                    // descendants follow in the expand phase).
                    if rerank && mode == Mode::Incremental {
                        build.seed(Seed::Auto)?;
                    }
                    Ok::<_, anyhow::Error>(())
                })
                .await?;
            at.extras = true;
            return Ok(Phase::Collect(at));
        }
        let ctx = self.ctx()?;
        let Some(m) = ctx.spec.members.get(at.member).cloned() else {
            return Ok(match ctx.mode {
                Mode::Incremental => Phase::Expand(ExpandAt::default()),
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
            let entries = self.state.entries.clone();
            let (page, next) = self
                .state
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
        let entries = self.state.entries.clone();
        let (page, next) = self
            .state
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
        let ctx = self.ctx()?;
        let mut keys: Vec<String> = Vec::new();
        ctx.stats.entries_read += entries.len() as u64;
        for e in &entries {
            let (rule_type, kind, key, flags, value_json, added) = match e {
                Entry::Changed(c) => (
                    RuleType::parse(&c.rule_type),
                    c.kind.as_str(),
                    c.key.as_str(),
                    c.flags,
                    c.value_json.as_str(),
                    c.added,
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
            let t = source::touch(kind, key, rt.as_str(), flags, value_json);
            if let Some(k) = t.key {
                keys.push(k);
            }
            ctx.touched.pattern |= t.pattern;
            ctx.touched.ip |= t.ip;
            if added
                && t.pattern
                && !ctx.touched.pattern_exception
                && Flags(flags).intersects(Flags::ALL_ALLOW)
                && picket_rules::Rule::from_stored(rt.as_str(), kind, key, flags, value_json)
                    .is_ok_and(|r| picket_rules::badfilter::is_pattern_exception(&r))
            {
                ctx.touched.pattern_exception = true;
            }
            if added {
                super::guard::check_entry(ctx, m, rt, kind, key, flags, value_json);
            }
        }
        keys.sort();
        keys.dedup();
        ctx.stats.changed_keys += keys.len() as u64;
        self.add_changed(keys).await?;
        Ok(())
    }

    /// Adds keys to the build's changed keys; returns how many were new.
    async fn add_changed(&mut self, keys: Vec<String>) -> Result<usize> {
        let bundle = self.bundle.clone();
        let keyset = self.state.keys.clone();
        let fresh = self.ctx()?.mode == Mode::Fresh;
        // Only the work file is written: this holds no writer of `core.db`.
        self.state
            .db
            .read(move |c| keyset.build(c, &bundle, fresh).add_changed(&keys))
            .await
    }

    /// Adds each changed key's listed descendants (bundles.md §2 "Changed keys": a prefix scan of
    /// the feeds' keys on the reversed name), bounded per step (core.md §3): at most
    /// [`DESCENDANTS_PER_STEP`] changed keys and [`DESCENDANT_ROWS_PER_STEP`] descendants, a key
    /// with more descendants continuing in the next step from where its scan stopped. A changed key
    /// below another changed key is skipped: its descendants are among its ancestor's, which sorts
    /// first; so are the descendants this phase adds.
    async fn expand(&mut self, at: ExpandAt) -> Result<Phase> {
        let bundle = self.bundle.clone();
        let entries = self.state.entries.clone();
        let keyset = self.state.keys.clone();
        let ctx = self.ctx()?;
        let fresh = ctx.mode == Mode::Fresh;
        // Member feeds whose `dns` rules the bundle compiles, with their snapshot runs.
        let feeds: Vec<(String, i64)> = {
            let view = View::new(&entries, &ctx.spec, &ctx.runs);
            view.feeds()
                .filter(|(f, _)| {
                    ctx.spec
                        .member(f)
                        .is_some_and(|m| ctx.spec.compiled_types(m).contains(&RuleType::Dns))
                })
                .map(|(f, r)| (f.to_string(), r))
                .collect()
        };
        if feeds.is_empty() {
            return Ok(Phase::Keys {
                cursor: String::new(),
            });
        }
        let (next, added) = self
            .state
            .db
            .read(move |c| expand_step(c, &entries, &keyset.build(c, &bundle, fresh), &feeds, at))
            .await?;
        if !added.is_empty() {
            self.insert_descendants(added).await?;
        }
        Ok(match next {
            Some(at) => Phase::Expand(at),
            None => Phase::Keys {
                cursor: String::new(),
            },
        })
    }

    /// Adds descendants found by an expand step to the changed keys.
    async fn insert_descendants(&mut self, keys: Vec<String>) -> Result<()> {
        let n = self.add_changed(keys).await?;
        self.ctx()?.stats.changed_keys += n as u64;
        Ok(())
    }

    /// Compiles one chunk of changed keys (bundles.md §2 steps 1–3).
    async fn keys(&mut self, cursor: String) -> Result<Phase> {
        let bundle = self.bundle.clone();
        let entries = self.state.entries.clone();
        let keyset = self.state.keys.clone();
        let ctx = self.ctx()?;
        let input = KeyPass {
            bundle: bundle.clone(),
            entries,
            keyset: keyset.clone(),
            spec: ctx.spec.clone(),
            runs: ctx.runs.clone(),
            wide: ctx.wide.clone(),
            seed: ctx.seed,
            mode: ctx.mode,
            hot_dir: ctx.hot_dir.clone(),
            cold_dir: ctx.cold_dir.clone(),
            cutoffs: ctx.state.tier.clone(),
            edge: ctx.spec.has_edge_bundle(),
        };
        let mut rich = ctx.rich.take().ok_or_else(|| anyhow!("rich builder missing"))?;
        let cur = cursor.clone();
        let (out, rich_back) = self
            .state
            .db
            .read(move |c| {
                let r = key_pass(c, &input, &cur, &mut rich);
                Ok::<_, anyhow::Error>((r, rich))
            })
            .await?;
        let ctx = self.ctx()?;
        ctx.rich = Some(rich_back);
        let out = out?;
        ctx.counts.badfiltered += out.counts.badfiltered;
        ctx.counts.entity_refused += out.counts.entity_refused;
        ctx.counts.unlinked += out.counts.unlinked;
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
        // Only the work file is written: this holds no writer of `core.db`.
        self.state
            .db
            .read(move |c| keyset.build(c, &bundle, direct).write(&ops))
            .await?;
        Ok(match last {
            Some(k) => Phase::Keys { cursor: k },
            None => Phase::Ips,
        })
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

/// One expand step: returns where to go on (`None`: done) and the descendants found.
fn expand_step(
    c: &rusqlite::Connection,
    entries: &crate::entries::Entries,
    build: &impl BuildKeys,
    feeds: &[(String, i64)],
    mut at: ExpandAt,
) -> Result<(Option<ExpandAt>, Vec<String>)> {
    let src = entries.open(c);
    let feeds: Vec<(&str, i64)> = feeds.iter().map(|(f, r)| (f.as_str(), *r)).collect();
    let mut found: BTreeSet<String> = BTreeSet::new();
    let mut rows_left = DESCENDANT_ROWS_PER_STEP;
    let mut roots_left = DESCENDANTS_PER_STEP;
    while rows_left > 0 {
        let (root, from_key) = match at.root.take() {
            Some(r) => r,
            None => {
                if roots_left == 0 {
                    break;
                }
                let Some(k) = build.changed_after(&at.cursor, 1)?.pop() else {
                    return Ok((None, found.into_iter().collect()));
                };
                at.cursor = k.clone();
                roots_left -= 1;
                // Below a changed key (or a descendant just added): covered by that key's scan.
                let mut covered = false;
                let mut s: &str = &k;
                while let Some(i) = s.rfind('.') {
                    s = &s[..i];
                    if found.contains(s) || build.is_changed(s)? {
                        covered = true;
                        break;
                    }
                }
                if covered {
                    continue;
                }
                (k.clone(), format!("{k}."))
            }
        };
        let hi = format!("{root}/");
        let limit = rows_left;
        let keys = src.keys_between(&feeds, &from_key, &hi, limit)?;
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
    /// The domain keys of the bundle-wide rules (their rich rules follow the orders and the
    /// entity table, so every build recomputes them).
    fn wide_keys(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .wide
            .orders
            .keys()
            .chain(self.wide.refused.iter())
            .filter_map(|o| match o.kind {
                "name" | "host_mapping" => Some(o.key.clone()),
                "ip_literal" => Some(picket_rules::name::reverse_dotted(&o.key)),
                _ => None,
            })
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
    /// The `$dnsrewrite` rules (at most [`MAX_WIDE_RULES`]).
    Rewrites,
    /// The `$denyallow` entity rules (at most [`MAX_WIDE_RULES`]).
    Entities,
    /// The rules at the entity rules' keys, after this key.
    Keys(String),
    /// The patterns, when an entity rule is one.
    Patterns,
    /// The IP rules, when an entity rule is one: staged ([`super::ipfold`]), then read a range
    /// group at a time from this position.
    Ips(Option<super::ipfold::StageCursor>),
    Done,
}

/// The bundle-wide inputs (urlfilter's rewrite orders and the entity table, bundles.md §2;
/// rules.md §3) read a bounded step at a time (core.md §3): the rewrites, the entity rules, the
/// rules of their keys a page per step, their pattern and IP groups when there are any, then the
/// expansion. The same inputs as one read of everything.
pub struct WidePass {
    at: WideAt,
    purpose: Action,
    exact: bool,
    orders: HashMap<source::OrderKey, picket_rules::order::MatchOrder>,
    wanted: HashSet<source::OrderKey>,
    keys: BTreeSet<String>,
    pattern_group: bool,
    ip_group: bool,
    candidates: Vec<(source::OrderKey, picket_rules::rule::RichRule)>,
}

impl WidePass {
    pub fn new(purpose: Action) -> WidePass {
        WidePass {
            at: WideAt::Rewrites,
            purpose,
            exact: false,
            orders: HashMap::new(),
            wanted: HashSet::new(),
            keys: BTreeSet::new(),
            pattern_group: false,
            ip_group: false,
            candidates: Vec::new(),
        }
    }

    /// One step; the inputs and the rewrite rules the exact filing wants once done.
    async fn step(
        &mut self,
        state: &SharedState,
        ctx: &mut Ctx,
    ) -> Result<Option<(BundleWide, HashSet<source::OrderKey>)>> {
        let (spec, runs) = (ctx.spec.clone(), ctx.runs.clone());
        let entries = state.entries.clone();
        let purpose = self.purpose.0;
        match std::mem::replace(&mut self.at, WideAt::Done) {
            WideAt::Rewrites => {
                let (rewrites, bad) = state
                    .db
                    .read(move |c| {
                        let view = View::new(&entries, &spec, &runs);
                        let mut bad = 0u64;
                        let r = view
                            .rewrites(c, MAX_WIDE_RULES, &mut bad)?
                            .map_err(|n| anyhow!("more than {n} $dnsrewrite rules"))?;
                        Ok::<_, anyhow::Error>((r, bad))
                    })
                    .await?;
                ctx.bad_rows += bad;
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
                let (rows, bad) = state
                    .db
                    .read(move |c| {
                        let view = View::new(&entries, &spec, &runs);
                        let mut bad = 0u64;
                        let r = view
                            .entity_rules(c, MAX_WIDE_RULES, &mut bad)?
                            .map_err(|n| anyhow!("more than {n} $denyallow entity rules"))?;
                        Ok::<_, anyhow::Error>((r, bad))
                    })
                    .await?;
                ctx.bad_rows += bad;
                for r in &rows {
                    match source::domain_key(&r.rule) {
                        Some(k) => {
                            self.keys.insert(k);
                        }
                        None => match r.rule.key_kind() {
                            picket_rules::Kind::Pattern | picket_rules::Kind::Regex => {
                                self.pattern_group = true
                            }
                            _ => self.ip_group = true,
                        },
                    }
                }
                self.at = WideAt::Keys(String::new());
            }
            WideAt::Keys(after) => {
                use std::ops::Bound::{Excluded, Unbounded};
                let page: Vec<String> = self
                    .keys
                    .range::<str, _>((Excluded(after.as_str()), Unbounded))
                    .take(state.compiler.step_rows(WIDE_KEYS_PER_STEP))
                    .cloned()
                    .collect();
                let last = page.last().cloned();
                let (cands, bad) = state
                    .db
                    .read(move |c| {
                        let view = View::new(&entries, &spec, &runs);
                        let mut bad = 0u64;
                        let mut out = Vec::new();
                        for k in &page {
                            let group = view.key_rules(c, k, &mut bad)?;
                            out.extend(compile::entity_candidates(purpose, &group));
                        }
                        Ok::<_, anyhow::Error>((out, bad))
                    })
                    .await?;
                ctx.bad_rows += bad;
                self.candidates.extend(cands);
                self.at = match last {
                    Some(k) => WideAt::Keys(k),
                    None if self.pattern_group => WideAt::Patterns,
                    None if self.ip_group => WideAt::Ips(None),
                    None => return Ok(Some(self.finish())),
                };
            }
            WideAt::Patterns => {
                let (cands, bad) = state
                    .db
                    .read(move |c| {
                        let view = View::new(&entries, &spec, &runs);
                        let mut bad = 0u64;
                        let pats = view
                            .patterns(c, MAX_PATTERN_RULES, &mut bad)?
                            .map_err(|n| anyhow!("more than {n} pattern rules"))?;
                        Ok::<_, anyhow::Error>((compile::entity_candidates(purpose, &pats), bad))
                    })
                    .await?;
                ctx.bad_rows += bad;
                self.candidates.extend(cands);
                self.at = if self.ip_group {
                    WideAt::Ips(None)
                } else {
                    return Ok(Some(self.finish()));
                };
            }
            WideAt::Ips(None) => {
                // `$badfilter` only relates rules of one range: the staged groups give the
                // candidates the whole IP group would.
                self.at = if super::ipfold::load_step(state, ctx).await? {
                    WideAt::Ips(Some(super::ipfold::fam_start(0)))
                } else {
                    WideAt::Ips(None)
                };
            }
            WideAt::Ips(Some(cursor)) => {
                let bundle = ctx.spec.id.clone();
                let rows = state.compiler.step_rows(super::ipfold::FOLD_ROWS);
                let b2 = bundle.clone();
                let (cands, next, bad) = state
                    .keys
                    .with_work(&b2, move |c| {
                        let mut bad = 0u64;
                        let (groups, cur, next) =
                            super::ipfold::read_groups(c, &bundle, &cursor, rows, &mut bad)?;
                        let mut out = Vec::new();
                        for g in &groups {
                            out.extend(compile::entity_candidates(purpose, g));
                        }
                        let next = next.map(|(fam, _)| {
                            if fam == cur.0 {
                                cur
                            } else {
                                super::ipfold::fam_start(fam)
                            }
                        });
                        Ok::<_, anyhow::Error>((out, next, bad))
                    })
                    .await?;
                ctx.bad_rows += bad;
                self.candidates.extend(cands);
                self.at = match next {
                    Some(c) => WideAt::Ips(Some(c)),
                    None => return Ok(Some(self.finish())),
                };
            }
            WideAt::Done => return Ok(Some(self.finish())),
        }
        Ok(None)
    }

    /// The expansion of the candidates' entities within the cap, and the inputs.
    fn finish(&mut self) -> (BundleWide, HashSet<source::OrderKey>) {
        let mut candidates = std::mem::take(&mut self.candidates);
        let (entities, refused) = compile::expand_entities(crate::psl::rules_list(), &mut candidates);
        (
            BundleWide {
                purpose: self.purpose,
                orders: std::mem::take(&mut self.orders),
                exact_orders: self.exact,
                entities,
                refused,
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
    wanted: HashSet<source::OrderKey>,
    filed: &HashMap<source::OrderKey, picket_rules::order::MatchOrder>,
) -> HashMap<source::OrderKey, picket_rules::order::MatchOrder> {
    let mut keys: Vec<source::OrderKey> = wanted.into_iter().collect();
    keys.sort();
    let orders: Vec<Option<picket_rules::order::MatchOrder>> =
        keys.iter().map(|k| filed.get(k).copied()).collect();
    keys.into_iter()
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
    wanted: HashSet<source::OrderKey>,
    orders: HashMap<source::OrderKey, picket_rules::order::MatchOrder>,
    /// The member feed being read (index into the view's feeds) and its cursor.
    feed: usize,
    cursor: Option<source::OrderCursor>,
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
}

struct KeyPassOut {
    ops: Vec<Op>,
    /// The last key of the chunk (`None`: the pass is done).
    last: Option<String>,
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
) -> Result<KeyPassOut> {
    let build = p.keyset.build(c, &p.bundle, p.mode == Mode::Fresh);
    let head = p.keyset.head(c, &p.bundle);
    let keys = build.changed_after(cursor, KEYS_PER_STEP)?;
    let view = View::new(&p.entries, &p.spec, &p.runs);
    let mut out = KeyPassOut {
        ops: Vec::new(),
        last: if keys.len() >= KEYS_PER_STEP {
            keys.last().cloned()
        } else {
            None
        },
        counts: CompileCounts::default(),
        bad: 0,
        pruned: 0,
    };
    // Kept (part, flags) of keys this chunk computed: their descendants later in the chunk read
    // them here.
    let mut local: HashMap<String, Option<(Part, Flags)>> = HashMap::new();
    let tiers: HashMap<&str, Tier> = p.spec.members.iter().map(|m| (m.feed.as_str(), m.tier)).collect();
    let src = p.entries.open(c);
    for key in keys {
        if !picket_bundle::delta::valid_key(key.as_bytes()) {
            out.bad += 1;
            continue;
        }
        let rows = view.key_rules_from(&src, &key, &mut out.bad)?;
        let kv = compile::compile_key(&p.wide, &rows, &mut out.counts);
        let old = if p.mode == Mode::Fresh {
            None
        } else {
            head.get(&key)?
        };
        let hash = KeyHash::of(p.seed, key.as_bytes());
        let new = match &kv {
            None => None,
            Some(kv) => {
                let (part, tier, rank_at) = super::tier::place(
                    c,
                    &p.bundle,
                    &p.spec,
                    p.cutoffs.as_ref(),
                    kv,
                    &rows,
                    &tiers,
                    old.as_ref(),
                    hash,
                )?;
                // Ancestors' kept state (bundles.md §2 subsumption pruning).
                let mut ancestors: Vec<(Flags, Part)> = Vec::new();
                let mut s: &str = &key;
                while let Some(i) = s.rfind('.') {
                    s = &s[..i];
                    if let Some(st) = ancestor_state(&build, &local, s)? {
                        ancestors.push((st.1, st.0));
                    }
                }
                let flags = kv.flags;
                if is_subsumed(flags, covering_subs(part, &ancestors)) {
                    out.pruned += 1;
                    None
                } else {
                    let value = if kv.rich.is_empty() {
                        picket_bundle::Value::flags_only(flags)
                    } else {
                        picket_bundle::Value::new(flags | Flags::HAS_RICH, rich.set(&kv.rich))
                    };
                    Some((part, value.0, tier, rank_at))
                }
            }
        };
        local.insert(
            key.clone(),
            new.as_ref()
                .map(|(pt, v, _, _)| (*pt, picket_bundle::Value::from_stored(*v).flags())),
        );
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

/// An ancestor's new kept (part, flags): this chunk's result, else the build's op, else its
/// unchanged compiled state.
fn ancestor_state(
    build: &impl BuildKeys,
    local: &HashMap<String, Option<(Part, Flags)>>,
    key: &str,
) -> Result<Option<(Part, Flags)>> {
    if let Some(s) = local.get(key) {
        return Ok(*s);
    }
    Ok(build
        .kept(key)?
        .map(|(part, v)| (part, picket_bundle::Value::from_stored(v).flags())))
}

impl HeavyJob for BuildJob {
    fn kind(&self) -> &str {
        super::JOB_KIND
    }

    fn target(&self) -> &str {
        &self.bundle
    }

    fn step(&mut self) -> BoxFuture<'_, Result<Step>> {
        Box::pin(async move {
            match self.run_step().await {
                Ok(s) => Ok(s),
                // A step that failed because a config restore took its rows away: the build
                // ends as one a restore ended, not as a failure (core.md §2).
                Err(e)
                    if self
                        .ctx
                        .as_deref()
                        .is_some_and(|c| !self.state.restore.is_current(c.generation)) =>
                {
                    tracing::info!(bundle = %self.bundle, error = %format!("{e:#}"), "a build step failed after a config restore");
                    self.restored().await?;
                    Ok(Step::Done)
                }
                // A step that failed because the bundle was deleted meanwhile, or created again
                // (its retirement took the work rows): it retires, raising nothing and retrying
                // nothing (#168).
                Err(e) if self.ctx.is_some() && !self.same_bundle().await => {
                    tracing::info!(bundle = %self.bundle, error = %format!("{e:#}"), "a build step failed after its bundle was deleted");
                    self.ctx = None;
                    self.phase = Phase::Done;
                    super::retire(&self.state, &self.bundle).await?;
                    Ok(Step::Done)
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    tracing::warn!(bundle = %self.bundle, error = %msg, "bundle build failed; the previous version stays");
                    super::fail(&self.state, &self.bundle, &msg).await;
                    self.ctx = None;
                    self.phase = Phase::Done;
                    Ok(Step::Done)
                }
            }
        })
    }
}
