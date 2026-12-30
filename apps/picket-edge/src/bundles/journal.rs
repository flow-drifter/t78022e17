//! The attempt's journal (#153 §3.7): for each publication of bundles from phase 1 until phase 3,
//! what every bundle it changed was before it, as ids and weak references, never parts. A failed
//! attempt's revert undoes the publications in reverse order, each republishing the state before
//! it exactly: a part still in memory (a union's retained version, a cold previous half, a part a
//! stuck query holds, a part the publication only relabelled) is reused, any other is reloaded
//! from the store, else from core ([`super::BundleManager::undo`]).
//!
//! The entries are taken where the edge publishes ([`super::BundleManager::swap`]), from the
//! version each bundle served and the one replacing it, so every kind of step (the head step and
//! its relabelled parts, a part, a group, a cold settle, a whole head, phase 1's unions, a bundle
//! the target adds) is undone the same way, and the record of what ran names each undo after the
//! publication it undoes.

use std::collections::HashMap;
use std::sync::{Arc, Weak};

use picket_api::logs::BundleVersion;
use picket_bundle::checksum::SetChecksum;
use picket_bundle::ips::IpShardId;
use picket_bundle::matcher::{Bundle, Cold, ColdPart};
use picket_bundle::patterns::PatternSegment;
use picket_bundle::reader::{ColdShard, HotShard, IpShard, PatternsPart};
use picket_bundle::rich::RichSegment;
use picket_bundle::shard_dir::ShardEntry;

use super::BundleManager;
use super::load::{HeadInfo, Loader};
use super::plan::object::Undo;
use super::store::{Caps, StepError};
use crate::desired::Desired;
use crate::dns::runtime::DnsRuntime;
use crate::edge::Edge;

/// A part's content, whatever head it is labelled with: its base, delta sequence and checksum.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Content {
    pub base: String,
    pub seq: u64,
    pub checksum: SetChecksum,
}

impl Content {
    fn of(base: &str, seq: u64, checksum: SetChecksum) -> Self {
        Content {
            base: base.to_owned(),
            seq,
            checksum,
        }
    }
}

/// A part a publication replaced or relabelled.
#[derive(Clone, Debug)]
pub struct Was<T> {
    /// The head it came from.
    pub label: Arc<str>,
    pub content: Content,
    /// The part itself, while something still holds it.
    pub part: Weak<T>,
    /// Its `rich.json`, while something still holds it (a relabel back needs it).
    pub rich: Weak<RichSegment>,
}

/// A hot shard before a publication.
#[derive(Clone, Debug)]
pub struct HotWas {
    pub number: u32,
    pub was: Was<HotShard>,
}

/// An IP shard before a publication: `None`, the publication added it.
#[derive(Clone, Debug)]
pub struct IpWas {
    pub id: IpShardId,
    pub was: Option<Was<IpShard>>,
}

/// The patterns part before a publication.
#[derive(Clone, Debug)]
pub struct PatternsWas {
    pub label: Arc<str>,
    pub patterns: Weak<PatternSegment>,
    pub rich: Weak<RichSegment>,
    /// The publication only relabelled it: the same segment serves under another head.
    pub relabelled: bool,
}

/// A cold shard before a publication.
#[derive(Clone, Debug)]
pub struct ColdShardWas {
    pub number: u32,
    /// Mid-move between a delta's upserts and deletes: only the part itself holds that.
    pub moving: bool,
    pub was: Was<ColdShard>,
}

/// A loaded cold part before a publication: its directory, its shards, its previous half.
#[derive(Clone, Debug)]
pub struct ColdPartWas {
    pub part: Weak<ColdPart>,
    pub dir: Vec<ShardEntry>,
    pub shards: Vec<ColdShardWas>,
    pub previous: Option<Box<ColdPartWas>>,
}

/// The cold part before a publication.
#[derive(Clone, Debug)]
pub enum ColdWas {
    None,
    NotLoaded,
    Loaded(ColdPartWas),
}

/// A union's retained version before a publication.
#[derive(Clone, Debug)]
pub enum PreviousWas {
    None,
    /// The one the version after it retains.
    Same,
    /// The version a block or scope bundle keeps ([`Bundle::keeping`]). It stays as it is while the
    /// attempt is undone: each part taken back holds its own rules again. Once dropped for lack of
    /// room it doesn't come back, and the `versions` entry is then `without`.
    Kept {
        without: BundleVersion,
    },
    /// Another one; `self_retained`: the version retained itself (phase 1's union of the version
    /// it ran), so it can be rebuilt as the bundle itself when nothing holds it any more.
    Other {
        part: Weak<Bundle>,
        self_retained: bool,
    },
}

/// A bundle's version before a publication, and what of it differs from the version after.
#[derive(Clone, Debug)]
pub struct VersionWas {
    /// The version itself, while something still holds it.
    pub whole: Weak<Bundle>,
    /// Its `versions` entry: the version rebuilt must have it.
    pub versions: BundleVersion,
    pub head: Arc<str>,
    pub hash_seed: u64,
    /// The heads of its layer's parts, in order.
    pub layer: Vec<Arc<str>>,
    pub previous: PreviousWas,
    /// Its hot directory, when the publication changed it.
    pub hot_dir: Option<Vec<ShardEntry>>,
    pub hot: Vec<HotWas>,
    pub ip: Vec<IpWas>,
    pub patterns: Option<PatternsWas>,
    /// Its cold part, when the publication changed it.
    pub cold: Option<ColdWas>,
}

/// A bundle before a publication.
#[derive(Clone, Debug)]
pub enum BundleWas {
    /// The publication added it (the target adds the bundle).
    Absent,
    Version(Box<VersionWas>),
}

impl VersionWas {
    /// Everything undoing it rebuilds is still in memory (#153 §3.7, §5.2: a part a stuck query
    /// holds costs nothing): the version itself, or each part the publication replaced (none, when
    /// it only relabelled them or attached a layer).
    fn in_memory(&self) -> bool {
        self.whole.strong_count() > 0
            || (self.hot.iter().all(|h| h.was.part.strong_count() > 0)
                && self
                    .ip
                    .iter()
                    .all(|x| x.was.as_ref().is_none_or(|w| w.part.strong_count() > 0))
                && self
                    .patterns
                    .as_ref()
                    .is_none_or(|p| p.patterns.strong_count() > 0)
                && match &self.cold {
                    Some(ColdWas::Loaded(w)) => w.part.strong_count() > 0,
                    _ => true,
                })
    }
}

/// What undoing a step costs (#153 §5.2's revert peak, from the plan's [`Undo`]): O's `ram` of
/// the parts it replaced that aren't in memory once it is published, their largest `scratch` and
/// each one's verify tolerance. `unknown`: a head's hints aren't known, or no step of the plan made
/// the publication; taken not to fit, so never undone together with another.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cost {
    pub ram: u64,
    pub scratch: u64,
    pub margin: u64,
    pub unknown: bool,
}

impl Cost {
    pub const UNKNOWN: Cost = Cost {
        ram: 0,
        scratch: 0,
        margin: 0,
        unknown: true,
    };

    pub fn of(u: &Undo) -> Self {
        Cost {
            ram: u.ram,
            scratch: u.scratch,
            margin: u.margin,
            unknown: !u.unknown.is_empty(),
        }
    }

    /// Both undone in one publication.
    pub fn with(self, o: Cost) -> Cost {
        Cost {
            ram: self.ram.saturating_add(o.ram),
            scratch: self.scratch.max(o.scratch),
            margin: self.margin.saturating_add(o.margin),
            unknown: self.unknown || o.unknown,
        }
    }

    /// The peak of the undo over `resident` bytes (`u64::MAX` when it isn't known).
    pub fn peak(&self, resident: u64) -> u64 {
        if self.unknown {
            return u64::MAX;
        }
        resident
            .saturating_add(self.ram)
            .saturating_add(self.scratch)
            .saturating_add(self.margin)
    }
}

/// One publication: what each bundle it changed was, and the names of the steps it published.
#[derive(Clone, Debug, Default)]
pub struct Entry {
    pub names: Vec<String>,
    pub bundles: Vec<(Arc<str>, BundleWas)>,
    /// The DNS runtime it replaced, when it published another (the degraded transition's
    /// transitional runtime, #153 §3.9): the undo publishes it again.
    pub dns: Option<Arc<DnsRuntime>>,
    /// What undoing it costs: its steps' ([`Cost::UNKNOWN`] when no step of the plan made it).
    pub cost: Cost,
    /// Its steps, when it published several and they add up to it ([`compose`]): each one's name,
    /// what the bundles it changed were after the step before it (the first, before the
    /// publication), the runtime it replaced and its cost. A revert with less headroom than the
    /// attempt had undoes them one by one (#153 §3.7), each republishing a state of the step
    /// sequence the attempt went through unpublished.
    pub steps: Vec<Entry>,
}

impl Entry {
    /// What undoing it costs now (#153 §5.2): its steps' costs (its own, with none), less those
    /// of the steps whose bundles are each, as they were before it, still in memory (or were added
    /// by it), which cost nothing.
    pub fn cost_now(&self) -> Cost {
        let held = |k: &Arc<str>| {
            self.bundles.iter().any(|(b, w)| {
                b == k
                    && match w {
                        BundleWas::Absent => true,
                        BundleWas::Version(v) => v.in_memory(),
                    }
            })
        };
        let free = |e: &Entry| !e.bundles.is_empty() && e.bundles.iter().all(|(k, _)| held(k));
        if self.steps.is_empty() {
            if free(self) { Cost::default() } else { self.cost }
        } else {
            self.steps
                .iter()
                .filter(|s| !free(s))
                .fold(Cost::default(), |c, s| c.with(s.cost))
        }
    }
}

/// `steps` add up to the publication that changed `bundles` and, when `dns`, replaced the
/// runtime: the first step that changed each bundle found the version the publication replaced,
/// none changed a bundle the publication didn't, and one replaced the runtime if it did.
pub fn compose(bundles: &[(Arc<str>, BundleWas)], dns: bool, steps: &[Entry]) -> bool {
    let first = |k: &Arc<str>| {
        steps
            .iter()
            .find_map(|s| s.bundles.iter().find(|(b, _)| b == k).map(|(_, w)| w))
    };
    bundles.iter().all(|(k, was)| match (first(k), was) {
        (Some(BundleWas::Absent), BundleWas::Absent) => true,
        (Some(BundleWas::Version(a)), BundleWas::Version(b)) => a.versions == b.versions,
        _ => false,
    }) && steps
        .iter()
        .all(|s| s.bundles.iter().all(|(k, _)| bundles.iter().any(|(b, _)| b == k)))
        && steps.iter().filter(|s| s.dns.is_some()).count() == usize::from(dns)
}

/// What a revert's next publication undoes ([`cut`]).
#[derive(Debug, PartialEq, Eq)]
pub enum Cut {
    /// The journal's last `n` entries (none: it is empty).
    Undo(usize),
    /// The last entry is short of the headroom by no more than what stuck queries pin: one more
    /// `wait_freed` deadline for them first.
    Wait,
    /// The last entry, short of the headroom alone, gives way to its steps.
    Split,
    /// A single step short of the headroom, undoing it peaking at `peak` bytes: the revert stops
    /// there (15:12), as a forward step whose planned peak no longer fits does, before anything is
    /// fetched.
    Refuse { peak: u64 },
}

/// Cuts a revert's next publication from the end of `entries` (#153 §3.7), as the attempt's
/// batches were cut (§3.5, §5.2): undoing the last entry has to fit `budget` over `resident`
/// bytes on its own, as a batch's first step does. Short of it by no more than `lingering`, the
/// bytes stuck queries pin, it waits for them; else, when it published several steps, it is
/// undone step by step, and a single step is refused. An undo that builds nothing (it removes a
/// bundle, or what it puts back is still in memory) is taken; so is a single step not costed,
/// the checks on what it actually builds deciding (one of several is split, as one short of the
/// headroom). With `merge`, each entry before the last joins while the peak of undoing them all,
/// plus `reserve`, still fits.
pub fn cut(entries: &[Entry], resident: u64, lingering: u64, budget: u64, reserve: u64, merge: bool) -> Cut {
    let mut rev = entries.iter().rev();
    let Some(last) = rev.next() else {
        return Cut::Undo(0);
    };
    let mut sum = last.cost_now();
    let peak = sum.peak(resident);
    if peak > budget && sum != Cost::default() {
        if lingering > 0 && !sum.unknown && peak.saturating_sub(lingering) <= budget {
            return Cut::Wait;
        }
        if last.steps.len() > 1 {
            return Cut::Split;
        }
        if !sum.unknown {
            return Cut::Refuse { peak };
        }
    }
    let mut n = 1;
    if merge {
        for e in rev {
            let joined = sum.with(e.cost_now());
            if joined.peak(resident).saturating_add(reserve) > budget {
                break;
            }
            sum = joined;
            n += 1;
        }
    }
    Cut::Undo(n)
}

/// The journal of the attempt under way, and of a revert left pending.
#[derive(Debug, Default)]
pub struct Journal {
    /// Publications are recorded (from the attempt's start until phase 3; never the revert's).
    pub recording: bool,
    pub entries: Vec<Entry>,
    /// The names of the steps the next publication holds.
    pub next_names: Vec<String>,
    /// The steps of the batch under way so far ([`Entry::steps`]).
    pub next_steps: Vec<Entry>,
    /// The `bundle_budget_mib` of the attempt that recorded it: a revert plans within its
    /// attempt's budget (#153 §3.7, §5.2). An attempt that continues a pending revert's journal
    /// sets its own, the newest.
    pub budget_mib: Option<u32>,
}

impl Journal {
    /// Records a publication that changed `bundles` (what each was) and replaced the runtime
    /// `dns`, when it changed anything. A publication of the batch under way (`batch`) takes the
    /// batch's step data: named after its steps (`next_names`), its undo costing what undoing
    /// them does, and its steps kept when there are several and they add up to it ([`compose`]).
    /// Any other (an eviction ahead of a step) is an entry of its own, named after the bundles it
    /// unloads and not costed, and leaves the batch's step data to the batch.
    pub fn record(&mut self, bundles: Vec<(Arc<str>, BundleWas)>, dns: Option<Arc<DnsRuntime>>, batch: bool) {
        if bundles.is_empty() && dns.is_none() {
            return;
        }
        let (names, steps) = if batch {
            (
                std::mem::take(&mut self.next_names),
                std::mem::take(&mut self.next_steps),
            )
        } else {
            (Vec::new(), Vec::new())
        };
        let names = if names.is_empty() {
            let verb = if batch { "publish" } else { "unload" };
            bundles.iter().map(|(k, _)| format!("{verb} {k}")).collect()
        } else {
            names
        };
        // A publication no step of the plan made isn't costed.
        let cost = if steps.is_empty() {
            Cost::UNKNOWN
        } else {
            steps.iter().fold(Cost::default(), |c, s| c.with(s.cost))
        };
        let steps = if steps.len() > 1 && compose(&bundles, dns.is_some(), &steps) {
            steps
        } else {
            Vec::new()
        };
        self.entries.push(Entry {
            names,
            bundles,
            dns,
            cost,
            steps,
        });
    }
}

fn hot_content(s: &HotShard) -> Content {
    Content::of(s.base_id(), s.seq(), s.checksum())
}

fn ip_content(s: &IpShard) -> Content {
    Content::of(s.base_id(), s.seq(), s.checksum())
}

fn cold_content(s: &ColdShard) -> Content {
    Content::of(s.base_id(), s.seq(), s.checksum())
}

fn cold_part_was(cp: &Arc<ColdPart>) -> ColdPartWas {
    ColdPartWas {
        part: Arc::downgrade(cp),
        dir: cp.dir().entries().to_vec(),
        shards: cp
            .shards()
            .iter()
            .map(|s| ColdShardWas {
                number: s.number,
                moving: s.moving_from.is_some(),
                was: Was {
                    label: Arc::clone(&s.head),
                    content: cold_content(s),
                    part: Arc::downgrade(s),
                    rich: Weak::new(),
                },
            })
            .collect(),
        previous: cp.previous().map(|p| Box::new(cold_part_was(p))),
    }
}

/// What `s` was, as `n` replaces it in one publication (`None` when it didn't change it).
pub fn diff(s: Option<&Arc<Bundle>>, n: Option<&Arc<Bundle>>) -> Option<BundleWas> {
    let s = match (s, n) {
        (None, None) => return None,
        (None, Some(_)) => return Some(BundleWas::Absent),
        (Some(s), Some(n)) if Arc::ptr_eq(s, n) => return None,
        (Some(s), _) => s,
    };
    let n = n.map(Arc::as_ref);
    let hot_dir = (n.map(|n| n.hot_dir().entries()) != Some(s.hot_dir().entries()))
        .then(|| s.hot_dir().entries().to_vec());
    let hot = s
        .hot_shards()
        .iter()
        .filter(|x| {
            !n.and_then(|n| n.hot_shards().iter().find(|y| y.number == x.number))
                .is_some_and(|y| Arc::ptr_eq(x, y))
        })
        .map(|x| HotWas {
            number: x.number,
            was: Was {
                label: Arc::clone(&x.head),
                content: hot_content(x),
                part: Arc::downgrade(x),
                rich: Arc::downgrade(x.rich_arc()),
            },
        })
        .collect();
    let mut ip: Vec<IpWas> = s
        .ip_shards()
        .filter(|x| {
            !n.and_then(|n| n.ip_shards().find(|y| y.id == x.id))
                .is_some_and(|y| Arc::ptr_eq(x, y))
        })
        .map(|x| IpWas {
            id: x.id,
            was: Some(Was {
                label: Arc::clone(&x.head),
                content: ip_content(x),
                part: Arc::downgrade(x),
                rich: Arc::downgrade(x.rich_arc()),
            }),
        })
        .collect();
    if let Some(n) = n {
        ip.extend(
            n.ip_shards()
                .filter(|y| !s.ip_shards().any(|x| x.id == y.id))
                .map(|y| IpWas { id: y.id, was: None }),
        );
    }
    let (sp, np) = (s.patterns(), n.map(Bundle::patterns));
    let patterns = (!np.is_some_and(|np| *np.head == *sp.head && Arc::ptr_eq(&np.patterns, &sp.patterns)))
        .then(|| PatternsWas {
            label: Arc::clone(&sp.head),
            patterns: Arc::downgrade(&sp.patterns),
            rich: Arc::downgrade(&sp.rich),
            relabelled: np.is_some_and(|np| Arc::ptr_eq(&np.patterns, &sp.patterns)),
        });
    let same_cold = match (s.cold(), n.map(Bundle::cold)) {
        (Cold::None, Some(Cold::None)) | (Cold::NotLoaded, Some(Cold::NotLoaded)) => true,
        (Cold::Loaded(a), Some(Cold::Loaded(b))) => Arc::ptr_eq(a, b),
        _ => false,
    };
    let cold = (!same_cold).then(|| match s.cold() {
        Cold::None => ColdWas::None,
        Cold::NotLoaded => ColdWas::NotLoaded,
        Cold::Loaded(cp) => ColdWas::Loaded(cold_part_was(cp)),
    });
    let previous = match (s.previous(), n.and_then(Bundle::previous)) {
        (None, _) => PreviousWas::None,
        (Some(_), _) if s.keeps() => PreviousWas::Kept {
            without: s.without_previous().versions(),
        },
        (Some(a), Some(b)) if Arc::ptr_eq(a, b) => PreviousWas::Same,
        (Some(a), _) => PreviousWas::Other {
            part: Arc::downgrade(a),
            self_retained: a.versions() == s.without_previous().without_overrides().versions(),
        },
    };
    Some(BundleWas::Version(Box::new(VersionWas {
        whole: Arc::downgrade(s),
        versions: s.versions(),
        head: s.head().into(),
        hash_seed: s.hash_seed(),
        layer: s.layer().iter().map(|o| Arc::clone(&o.head)).collect(),
        previous,
        hot_dir,
        hot,
        ip,
        patterns,
        cold,
    })))
}

fn lerr(e: picket_bundle::reader::LoadError) -> StepError {
    StepError::retry("load", e.to_string())
}

fn gone(head: &HeadInfo, part: String) -> StepError {
    StepError::permanent(
        "revert",
        format!("head {} names no {part}", picket_api::ids::short_id(&head.id)),
    )
}

/// Where a revert takes back a part a publication replaced or relabelled
/// ([`super::BundleManager::rebuild`]): the part itself while something holds it; the same part
/// serving now under another head, relabelled back; else the part reloaded from the head it came
/// from, from the store or core, within what the budget leaves.
pub(super) struct Source<'a> {
    pub edge: &'a Edge,
    pub mgr: &'a BundleManager,
    pub cfg: &'a Desired,
    pub bundle: &'a str,
    pub heads: HashMap<Arc<str>, Arc<HeadInfo>>,
}

impl Source<'_> {
    pub async fn head(&mut self, id: &Arc<str>) -> Result<Arc<HeadInfo>, StepError> {
        if let Some(h) = self.heads.get(id) {
            return Ok(Arc::clone(h));
        }
        let h = self.mgr.head_info(self.edge, self.bundle, id).await?;
        self.heads.insert(Arc::clone(id), Arc::clone(&h));
        Ok(h)
    }

    fn loader<'b>(&'b self, head: &'b HeadInfo) -> Loader<'b> {
        Loader {
            edge: self.edge,
            mgr: self.mgr,
            bundle: self.bundle,
            head,
            caps: Caps::of(&self.cfg.memory),
            allowance: self.mgr.revert_allowance(self.edge, self.cfg),
        }
    }

    pub async fn rich(
        &mut self,
        label: &Arc<str>,
        held: &Weak<RichSegment>,
    ) -> Result<Arc<RichSegment>, StepError> {
        if let Some(r) = held.upgrade() {
            return Ok(r);
        }
        let head = self.head(label).await?;
        self.loader(&head).rich().await
    }

    pub async fn hot(&mut self, now: &Bundle, h: &HotWas) -> Result<Arc<HotShard>, StepError> {
        if let Some(p) = h.was.part.upgrade() {
            return Ok(p);
        }
        if let Some(y) = now.hot_shards().iter().find(|y| hot_content(y) == h.was.content) {
            let rich = self.rich(&h.was.label, &h.was.rich).await?;
            return y
                .in_head(Arc::clone(&h.was.label), rich)
                .map(Arc::new)
                .map_err(lerr);
        }
        let head = self.head(&h.was.label).await?;
        let r = head
            .head
            .shard(h.number)
            .ok_or_else(|| gone(&head, format!("shards/{}", h.number)))?;
        let rich = self.rich(&h.was.label, &h.was.rich).await?;
        self.loader(&head).hot(r, None, &rich).await
    }

    pub async fn ip(
        &mut self,
        now: &Bundle,
        id: IpShardId,
        w: &Was<IpShard>,
    ) -> Result<Arc<IpShard>, StepError> {
        if let Some(p) = w.part.upgrade() {
            return Ok(p);
        }
        if let Some(y) = now.ip_shards().find(|y| ip_content(y) == w.content) {
            let rich = self.rich(&w.label, &w.rich).await?;
            return y.in_head(Arc::clone(&w.label), rich).map(Arc::new).map_err(lerr);
        }
        let head = self.head(&w.label).await?;
        let r = head
            .head
            .ip_shard(id)
            .ok_or_else(|| gone(&head, format!("ip_shards/{id}")))?;
        let rich = self.rich(&w.label, &w.rich).await?;
        self.loader(&head).ip(r, None, &rich).await
    }

    pub async fn patterns(&mut self, now: &Bundle, p: &PatternsWas) -> Result<PatternsPart, StepError> {
        if let (Some(patterns), Some(rich)) = (p.patterns.upgrade(), p.rich.upgrade()) {
            return Ok(PatternsPart {
                head: Arc::clone(&p.label),
                patterns,
                rich,
            });
        }
        let rich = self.rich(&p.label, &p.rich).await?;
        if p.relabelled {
            return now.patterns().in_head(Arc::clone(&p.label), rich).map_err(lerr);
        }
        let head = self.head(&p.label).await?;
        self.loader(&head).patterns(&rich, None).await
    }

    /// The cold part `w` was: itself, or its shards under its directory over its previous half.
    pub async fn cold(&mut self, now: &Bundle, w: &ColdPartWas) -> Result<Arc<ColdPart>, StepError> {
        if let Some(p) = w.part.upgrade() {
            return Ok(p);
        }
        let previous = match &w.previous {
            None => None,
            Some(pw) => Some(match pw.part.upgrade() {
                Some(p) => p,
                // The union keeps one previous half at most (#153 §5.4).
                None if pw.previous.is_none() => Arc::new(self.cold_shards(now, pw, None).await?),
                None => {
                    return Err(StepError::retry("revert", "a nested cold previous half is gone"));
                }
            }),
        };
        Ok(Arc::new(self.cold_shards(now, w, previous).await?))
    }

    async fn cold_shards(
        &mut self,
        now: &Bundle,
        w: &ColdPartWas,
        previous: Option<Arc<ColdPart>>,
    ) -> Result<ColdPart, StepError> {
        let mut shards = Vec::with_capacity(w.shards.len());
        for s in &w.shards {
            shards.push(self.cold_shard(now, s).await?);
        }
        ColdPart::new(&w.dir, shards, previous).map_err(lerr)
    }

    async fn cold_shard(&mut self, now: &Bundle, s: &ColdShardWas) -> Result<Arc<ColdShard>, StepError> {
        if let Some(p) = s.was.part.upgrade() {
            return Ok(p);
        }
        if s.moving {
            return Err(StepError::retry(
                "revert",
                format!("cold shard {} was mid-move and is gone", s.number),
            ));
        }
        if let Cold::Loaded(cp) = now.cold() {
            let same = std::iter::successors(Some(&**cp), |p| p.previous().map(|x| &**x))
                .flat_map(|p| p.shards().iter())
                .find(|y| y.moving_from.is_none() && cold_content(y) == s.was.content);
            if let Some(y) = same {
                return Ok(Arc::new(y.in_head(Arc::clone(&s.was.label))));
            }
        }
        let head = self.head(&s.was.label).await?;
        let r = head
            .head
            .cold_shard(s.number)
            .ok_or_else(|| gone(&head, format!("cold_shards/{}", s.number)))?;
        self.loader(&head).cold(r, None).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1 << 20;

    /// An entry named `name` whose undo rebuilds `mib` MiB, with `steps`.
    fn entry(name: &str, mib: u64, steps: Vec<Entry>) -> Entry {
        Entry {
            names: vec![name.to_owned()],
            cost: Cost {
                ram: mib * MIB,
                ..Cost::default()
            },
            steps,
            ..Entry::default()
        }
    }

    /// A bundle's version before a publication, `v`, with no part in memory.
    fn version(v: &str) -> BundleWas {
        BundleWas::Version(Box::new(VersionWas {
            whole: Weak::new(),
            versions: BundleVersion::Plain(v.to_owned()),
            head: v.into(),
            hash_seed: 0,
            layer: Vec::new(),
            previous: PreviousWas::None,
            hot_dir: None,
            hot: vec![HotWas {
                number: 0,
                was: Was {
                    label: v.into(),
                    content: Content::of(v, 0, SetChecksum::default()),
                    part: Weak::new(),
                    rich: Weak::new(),
                },
            }],
            ip: Vec::new(),
            patterns: None,
            cold: None,
        }))
    }

    /// An eviction ahead of a batch's step (#261 item 9): an entry of its own, which leaves the
    /// batch's step data to the batch's publication, and a publication that changes nothing
    /// takes none of it. (Every swap took it: the eviction's entry got the batch's names and
    /// cost, the batch's none.)
    #[test]
    fn an_eviction_mid_batch_leaves_the_batch_its_step_data() {
        let mut j = Journal {
            recording: true,
            next_names: vec!["tier2 a shards/1".into(), "tier2 a shards/2".into()],
            next_steps: vec![
                Entry {
                    bundles: vec![("a".into(), version("a1"))],
                    ..entry("tier2 a shards/1", 1, vec![])
                },
                Entry {
                    bundles: vec![("a".into(), version("a2"))],
                    ..entry("tier2 a shards/2", 2, vec![])
                },
            ],
            ..Journal::default()
        };
        j.record(Vec::new(), None, true);
        assert!(j.entries.is_empty(), "nothing changed, nothing recorded");
        j.record(vec![("z".into(), version("z"))], None, false);
        j.record(vec![("a".into(), version("a1"))], None, true);
        let got: Vec<(Vec<String>, Cost, usize)> = j
            .entries
            .iter()
            .map(|e| (e.names.clone(), e.cost, e.steps.len()))
            .collect();
        assert_eq!(
            got,
            vec![
                (vec!["unload z".to_owned()], Cost::UNKNOWN, 0),
                (
                    vec!["tier2 a shards/1".to_owned(), "tier2 a shards/2".to_owned()],
                    Cost {
                        ram: 3 * MIB,
                        ..Cost::default()
                    },
                    2
                ),
            ]
        );
        assert!(j.next_names.is_empty() && j.next_steps.is_empty());
    }

    #[test]
    fn a_revert_undoes_entries_together_while_they_fit_and_splits_one_that_doesnt() {
        let (budget, reserve) = (100 * MIB, 2 * MIB);
        let j = vec![
            entry("a", 10, vec![]),
            entry("b", 20, vec![]),
            entry("c", 30, vec![]),
        ];
        assert_eq!(cut(&j, 30 * MIB, 0, budget, reserve, true), Cut::Undo(3));
        // c and b: 40 + 50 + 2 fits; a joining them, 102, doesn't.
        assert_eq!(cut(&j, 40 * MIB, 0, budget, reserve, true), Cut::Undo(2));
        // c alone fits without the reserve; b joins only with it.
        assert_eq!(cut(&j, 70 * MIB, 0, budget, reserve, true), Cut::Undo(1));
        assert_eq!(
            cut(&j, 0, 0, budget, reserve, false),
            Cut::Undo(1),
            "one at a time"
        );
        // c over the headroom alone, a single step: refused...
        assert_eq!(
            cut(&j, 80 * MIB, 0, budget, reserve, true),
            Cut::Refuse { peak: 110 * MIB }
        );
        // ... unless what stuck queries pin covers the shortfall: then it waits for them.
        assert_eq!(cut(&j, 80 * MIB, 10 * MIB, budget, reserve, true), Cut::Wait);
        assert_eq!(
            cut(&j, 80 * MIB, 9 * MIB, budget, reserve, true),
            Cut::Refuse { peak: 110 * MIB }
        );
        // Several steps: undone one by one.
        let steps = vec![entry("c1", 10, vec![]), entry("c2", 20, vec![])];
        let j = vec![entry("a", 10, vec![]), entry("c", 30, steps)];
        assert_eq!(cut(&j, 80 * MIB, 0, budget, reserve, true), Cut::Split);
        assert_eq!(cut(&j, 70 * MIB, 0, budget, reserve, true), Cut::Undo(1));
        assert_eq!(cut(&[], 0, 0, budget, reserve, true), Cut::Undo(0));
    }

    #[test]
    fn an_unknown_cost_is_never_joined_and_what_is_in_memory_costs_nothing() {
        let unknown = Entry {
            cost: Cost::UNKNOWN,
            ..entry("u", 0, vec![])
        };
        let j = vec![unknown.clone(), entry("b", 1, vec![])];
        assert_eq!(cut(&j, 0, 0, 100 * MIB, 0, true), Cut::Undo(1));
        let j = vec![entry("b", 1, vec![]), unknown.clone()];
        assert_eq!(cut(&j, 0, 0, 100 * MIB, 0, true), Cut::Undo(1), "tried alone");
        // Of several steps, one not costed: undone step by step.
        let steps = vec![entry("s1", 1, vec![]), unknown];
        let j = vec![entry("b", 1, vec![]), entry("s", 1, steps)];
        assert_eq!(cut(&j, 0, 0, 100 * MIB, 0, true), Cut::Split);
        // A bundle the publication added leaves at no cost, whatever the plan said.
        let added = Entry {
            bundles: vec![(Arc::from("n"), BundleWas::Absent)],
            ..entry("add n", 500, vec![])
        };
        assert_eq!(added.cost_now(), Cost::default());
        let j = vec![entry("b", 10, vec![]), added.clone()];
        assert_eq!(cut(&j, 80 * MIB, 0, 100 * MIB, 2 * MIB, true), Cut::Undo(2));
        // Building nothing, it is taken over a budget already passed: it can only free.
        assert_eq!(cut(&j, 120 * MIB, 0, 100 * MIB, 2 * MIB, true), Cut::Undo(1));
        // A part no longer in memory costs what the plan said; a step that only added costs
        // nothing beside it.
        let o = Entry {
            bundles: vec![(Arc::from("b"), version("o"))],
            ..entry("swap b", 7, vec![])
        };
        assert_eq!(o.cost_now().ram, 7 * MIB);
        let both = Entry {
            bundles: vec![
                (Arc::from("b"), version("o")),
                (Arc::from("n"), BundleWas::Absent),
            ],
            steps: vec![
                Entry {
                    bundles: vec![(Arc::from("b"), version("o"))],
                    ..entry("swap b", 7, vec![])
                },
                Entry {
                    bundles: vec![(Arc::from("n"), BundleWas::Absent)],
                    ..entry("add n", 3, vec![])
                },
            ],
            ..entry("swap b, add n", 10, vec![])
        };
        assert_eq!(both.cost_now().ram, 7 * MIB);
    }

    #[test]
    fn steps_are_kept_only_when_they_add_up_to_their_publication() {
        let b = || (Arc::<str>::from("b"), version("o"));
        let n = || (Arc::<str>::from("n"), BundleWas::Absent);
        let step = |bundles: Vec<(Arc<str>, BundleWas)>| Entry {
            bundles,
            ..Entry::default()
        };
        let published = vec![b(), n()];
        let steps = vec![
            step(vec![b()]),
            step(vec![n()]),
            step(vec![(Arc::from("b"), version("t1"))]),
        ];
        assert!(compose(&published, false, &steps));
        // The first step changing b found another version than the publication replaced.
        let later = vec![step(vec![(Arc::from("b"), version("t1"))]), step(vec![b(), n()])];
        assert!(!compose(&published, false, &later));
        // A step changed a bundle the publication didn't; one the publication changed no step did.
        assert!(!compose(&[b()], false, &[step(vec![b()]), step(vec![n()])]));
        assert!(!compose(&published, false, &[step(vec![b()])]));
        // The runtime: replaced by a step when, and only when, the publication replaced it.
        let rt = Entry {
            dns: Some(Arc::new(
                DnsRuntime::build(Arc::new(picket_api::edge_config::EdgeConfig::default())).unwrap(),
            )),
            ..Entry::default()
        };
        assert!(!compose(&published, false, &[step(vec![b(), n()]), rt.clone()]));
        assert!(compose(&published, true, &[step(vec![b(), n()]), rt]));
        assert!(!compose(&published, true, &[step(vec![b(), n()])]));
    }
}
