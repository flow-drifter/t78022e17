//! The per-bundle activation planner (#153 §5.2, step 4a): one pure function that both the
//! preflight and the activation call, so the steps checked are the steps run.
//!
//! [`plan`] turns a bundle as it runs and the head it moves to into §3.5's steps, in the order
//! [`super::BundleManager`]'s activation publishes them: the head step (unchanged parts move to
//! the new head; `rich.json` when it changes), the cold shards (per shard under an unchanged
//! directory, per group across a split or merge), the hot shards (the same), the IP shards and
//! their removal, `patterns.bin`, and the cold settle. A bundle that isn't running, or whose hash
//! seed changes, is one whole-head step. Parts pair by directory entry; a split or merge group is
//! closed under range overlap and swaps under an intermediate directory, so it is always one step.
//! A number naming another range (#153 step 0) makes the changed hot (or cold) shards one group.
//!
//! Each step carries what it builds (the head's `ram` hints, less what a delta shares with the
//! part it applies to), the largest `scratch` among its parts, the verify tolerance of each part
//! it builds (each is checked against its own `ram`), and what it frees once the queries holding
//! the replaced parts end. Its peak is the memory resident when it starts plus what it builds,
//! its scratch and the tolerance; the resident memory then moves by what it built less what it
//! freed. Shared allocations count once ([`Bundle::allocations`]).
//!
//! **The layer** (#153 §3.2, step 5): at the head step a block or scope bundle whose heads'
//! `overrides.bin` differ attaches its activation layer, every participating head's allow items,
//! so a block and the exception overriding it in different parts can't expose a name both heads
//! leave unblocked while the parts swap ([`layer_of`]). The head step builds it (each file's
//! `ram`, its `scratch`, its verify tolerance), and it stays resident until the config swap
//! drops it. A layer whose plan passes the budget attaches nothing new ([`Layer::Refused`]).

use std::collections::BTreeSet;
use std::sync::Arc;

use picket_bundle::alloc::tolerance;
use picket_bundle::head::{Head, IpShardRef, PATTERNS, RICH, ShardRef};
use picket_bundle::ips::IpShardId;
use picket_bundle::matcher::{Bundle, Cold, HeadMeta};
use picket_bundle::overrides::{OverridesRef, layer_fits};
use picket_bundle::shard_dir::{ShardDir, ShardEntry};
use picket_rules::matcher::BundlePurpose;

pub mod batch;
pub mod object;
pub mod taint;

/// One step of a bundle's activation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StepKind {
    /// The whole head at once: a bundle not running yet, or a hash seed change.
    Whole,
    /// The head step: unchanged parts move to the head, which reads its `rich.json`.
    Head,
    /// One cold shard under an unchanged cold directory.
    Cold(u32),
    /// A cold split or merge group: the new shards `add` replace `replaces` under the
    /// intermediate directory `dir`.
    ColdGroup {
        add: Vec<u32>,
        replaces: Vec<u32>,
        dir: Vec<ShardEntry>,
    },
    /// The cold part of a bundle with nothing cold to move from.
    ColdWhole,
    /// One hot shard under an unchanged directory entry.
    Hot(u32),
    /// A hot split or merge group, as [`StepKind::ColdGroup`].
    HotGroup {
        add: Vec<u32>,
        replaces: Vec<u32>,
        dir: Vec<ShardEntry>,
    },
    Ip(IpShardId),
    IpRemove(IpShardId),
    Patterns,
    /// The cold part without its previous half, or no cold part for a head without one.
    ColdSettle,
}

impl StepKind {
    /// The part names the step activates, as events and errors name them.
    pub fn part(&self) -> String {
        match self {
            StepKind::Whole | StepKind::Head => "head".into(),
            StepKind::Cold(n) => format!("cold_shards/{n}"),
            StepKind::ColdGroup { add, .. } => format!("cold_shards/{}", join(add)),
            StepKind::ColdWhole => "cold_shards".into(),
            StepKind::Hot(n) => format!("shards/{n}"),
            StepKind::HotGroup { add, .. } => format!("shards/{}", join(add)),
            StepKind::Ip(id) | StepKind::IpRemove(id) => format!("ip_shards/{id}"),
            StepKind::Patterns => format!("segments/{PATTERNS}"),
            StepKind::ColdSettle => "cold_shards".into(),
        }
    }
}

fn join(ns: &[u32]) -> String {
    ns.iter().map(u32::to_string).collect::<Vec<_>>().join(",")
}

/// One step and its memory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    pub kind: StepKind,
    /// Bytes its new parts hold (their `ram`, less what a delta shares).
    pub builds: u64,
    /// The largest `scratch` among them.
    pub scratch: u64,
    /// The verify tolerance of each part it builds, summed: what the check of each built part
    /// against its `ram` admits ([`super::load::check_ram`]).
    pub margin: u64,
    /// Bytes freed once the queries holding the parts it replaces end.
    pub frees: u64,
    /// The resident memory when it starts plus `builds`, `scratch` and `margin`.
    pub peak: u64,
}

/// A bundle's steps from a resident memory of `start` bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub steps: Vec<Step>,
    pub start: u64,
    /// The highest step peak (`start` when there is nothing to do).
    pub peak: u64,
    /// The resident memory after the last step, every replaced part freed. It holds the layer
    /// the head step attaches, which only the config swap drops.
    pub end: u64,
    /// What the head step does with the layer.
    pub layer: Layer,
}

/// What a bundle's head step does with its activation layer (#153 §3.2, §3.8; step 5).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Layer {
    /// None is needed: an allow bundle (union mode is step 6) or any change of purpose, no head
    /// step, or every head whose parts are active and the target name the same `overrides.bin`
    /// with no layer attached. An answer change alone needs none either: a layer holds no answers, and
    /// the parts swap one by one as before (step 6 stages it).
    #[default]
    None,
    /// The attached layer already holds the allow items of every participating head.
    Kept,
    /// Attach these heads' files, one head per file: the layer gets `L ∪ ⋃ overrides(H)` for
    /// every head `H` whose parts are active and the target.
    Attach(Vec<(Arc<str>, OverridesRef)>),
    /// A layer would attach, but may not: why. The bundle activates without a new one, as
    /// before step 5; one already attached stays until the config swap.
    Refused(NoLayer, String),
}

/// Why no new layer attaches ([`Layer::Refused`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoLayer {
    /// A head of `V` has no record of its overrides (§3.8).
    NoRecord,
    /// A head of `V` holds answers, which a layer could turn into a pass (§3.2).
    Answers,
    /// The layer, or the step with it, passes its budget.
    Budget,
    /// Phase 1 couldn't attach it: a file core no longer has, a bundle that no longer runs.
    Unattached,
}

impl Layer {
    /// The bytes the files it attaches hold, by their heads' `ram`.
    pub fn ram(&self) -> u64 {
        match self {
            Layer::Attach(v) => v.iter().fold(0u64, |n, (_, o)| n.saturating_add(o.ram)),
            _ => 0,
        }
    }

    /// What building the files it attaches costs: (`ram`, largest `scratch`, the verify
    /// tolerance of each).
    pub fn cost(&self) -> (u64, u64, u64) {
        match self {
            Layer::Attach(v) => (
                self.ram(),
                v.iter().map(|(_, o)| o.scratch).max().unwrap_or(0),
                margins(v.iter().map(|(_, o)| o.ram)),
            ),
            _ => (0, 0, 0),
        }
    }
}

/// The layer `b`'s head step to `target` (`target_id`) needs (#153 §3.2): the participating
/// heads `V` are those whose parts are active ([`Bundle::part_heads`]), those the attached layer
/// holds, and the target. Each file the layer doesn't hold yet attaches once, under the first
/// head naming it. No new layer attaches (it is [`Layer::Refused`]) when a head of `V` holds
/// answers (`has_answers`: a layer's exception can turn a host mapping into a pass, §3.2 "ladder
/// stops"), when a head of `V` has no record of its overrides (§3.8), or when the layer's
/// patterns or entities pass the budget they share ([`layer_fits`]).
pub fn layer_of(b: &Bundle, target: &Head, target_id: &str) -> Layer {
    layer_with(b, target, target_id, true)
}

/// [`layer_of`], refusing a layer for the answers a head of `V` holds only with `answers_refuse`.
/// The whole-object planner's degraded split takes the layer without it (§3.9): the bundle's
/// answers are then the transition's risk, not the layer's.
fn layer_with(b: &Bundle, target: &Head, target_id: &str, answers_refuse: bool) -> Layer {
    // An allow bundle, or any change of purpose: the parts swap one by one as before.
    if target.purpose == BundlePurpose::Allow || target.purpose != b.purpose() {
        return Layer::None;
    }
    let mine = HeadMeta::of(target, target_id.into());
    let blob = |m: &HeadMeta| m.overrides.as_ref().map(|o| o.blob.clone());
    let mut heads: Vec<HeadMeta> = Vec::new();
    let mut missing: Option<Arc<str>> = None;
    for h in b.part_heads() {
        if *h == *target_id {
            continue;
        }
        match b.head_meta(&h) {
            Some(m) if m.overrides.is_some() => heads.push(m.clone()),
            _ => {
                missing.get_or_insert(h);
            }
        }
    }
    heads.push(mine.clone());
    if b.layer().is_empty() && missing.is_none() && heads.iter().all(|m| blob(m) == blob(&mine)) {
        return Layer::None;
    }
    if let Some(h) = missing {
        return Layer::Refused(
            NoLayer::NoRecord,
            format!(
                "head {} has no record of its overrides",
                picket_api::ids::short_id(&h)
            ),
        );
    }
    let held: Vec<&HeadMeta> = b.layer().iter().filter_map(|o| b.head_meta(&o.head)).collect();
    let mut add: Vec<(Arc<str>, OverridesRef)> = Vec::new();
    for m in &heads {
        let Some(o) = &m.overrides else { continue };
        let have = b.layer().iter().any(|p| *p.blob == *o.blob) || add.iter().any(|(_, a)| a.blob == o.blob);
        if !have {
            add.push((Arc::clone(&m.id), o.clone()));
        }
    }
    if add.is_empty() {
        return Layer::Kept;
    }
    if let Some(m) = heads
        .iter()
        .chain(held.iter().copied())
        .find(|m| answers_refuse && m.has_answers)
    {
        return Layer::Refused(
            NoLayer::Answers,
            format!(
                "head {} holds answers, which a layer could turn into a pass",
                picket_api::ids::short_id(&m.id)
            ),
        );
    }
    // The layer's files, each once: those it holds and those it gains.
    let mut files: Vec<&OverridesRef> = Vec::new();
    for o in held
        .iter()
        .filter_map(|m| m.overrides.as_ref())
        .chain(add.iter().map(|(_, o)| o))
    {
        if !files.iter().any(|f| f.blob == o.blob) {
            files.push(o);
        }
    }
    if let Err(why) = layer_fits(&files) {
        return Layer::Refused(NoLayer::Budget, format!("the layer is over its budget: {why}"));
    }
    Layer::Attach(add)
}

impl Plan {
    /// The first step whose peak passes `budget`.
    pub fn over(&self, budget: u64) -> Option<&Step> {
        self.steps.iter().find(|s| s.peak > budget)
    }
}

fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// True when a part at (`base`, `seq`) continues `r`'s chain: the deltas after it apply to it.
fn continues(base: &str, seq: u64, r_base: &str, r_base_seq: u64, r_seq: u64, deltas: &[u64]) -> bool {
    base == r_base && seq < r_seq && (seq == r_base_seq || deltas.contains(&seq))
}

/// What building a hot, cold or IP part costs and frees, given the part it replaces (if any) as
/// (base id, seq, checksum, bytes held, overlay bytes) and its reference's chain.
struct PartCost {
    builds: u64,
    scratch: u64,
    /// The verify tolerance of the part built: what [`super::load::check_ram`] admits over its
    /// `ram`.
    margin: u64,
    frees: u64,
}

/// A step before its peak is known: what it builds, its largest scratch, the verify tolerance of
/// each part it builds, and what it frees.
struct Raw {
    kind: StepKind,
    builds: u64,
    scratch: u64,
    margin: u64,
    frees: u64,
}

fn raw(kind: StepKind, builds: u64, scratch: u64, margin: u64, frees: u64) -> Raw {
    Raw {
        kind,
        builds,
        scratch,
        margin,
        frees,
    }
}

/// The verify tolerance of each of `rams`, summed (each part is checked against its own `ram`).
fn margins(rams: impl IntoIterator<Item = u64>) -> u64 {
    rams.into_iter().fold(0u64, |n, r| n.saturating_add(tolerance(r)))
}

#[allow(
    clippy::too_many_arguments,
    reason = "a part reference's fields and the part it replaces"
)]
fn part_cost(
    held: Option<(&str, u64, u128, u64, u64)>,
    r_base: &str,
    r_base_seq: u64,
    r_seq: u64,
    r_checksum: u128,
    deltas: &[u64],
    ram: u64,
    scratch: u64,
) -> Option<PartCost> {
    match held {
        Some((base, seq, cs, _, _)) if base == r_base && seq == r_seq && cs == r_checksum => None,
        Some((base, seq, _, mem, overlay)) if continues(base, seq, r_base, r_base_seq, r_seq, deltas) => {
            // The base is shared; a new overlay replaces the old one.
            let shared = mem.saturating_sub(overlay);
            Some(PartCost {
                builds: ram.saturating_sub(shared),
                scratch,
                margin: tolerance(ram),
                frees: overlay,
            })
        }
        Some((_, _, _, mem, _)) => Some(PartCost {
            builds: ram,
            scratch,
            margin: tolerance(ram),
            frees: mem,
        }),
        None => Some(PartCost {
            builds: ram,
            scratch,
            margin: tolerance(ram),
            frees: 0,
        }),
    }
}

fn seqs(r: &[picket_bundle::head::DeltaRef]) -> Vec<u64> {
    r.iter().map(|d| d.seq).collect()
}

/// Groups of directory change: the entries of `new` not in `cur`, with the entries of `cur` not
/// in `new` they overlap, each group closed under range overlap. Each is (new shards, replaced
/// shards, the directory after it). One group when an intermediate directory would give a
/// number two ranges (#153 step 0).
type Group = (Vec<u32>, Vec<u32>, Vec<ShardEntry>);

fn groups(cur: &[ShardEntry], new: &[ShardEntry]) -> Vec<Group> {
    let added: Vec<ShardEntry> = new.iter().filter(|e| !cur.contains(e)).copied().collect();
    let removed: Vec<ShardEntry> = cur.iter().filter(|e| !new.contains(e)).copied().collect();
    if added.is_empty() && removed.is_empty() {
        return Vec::new();
    }
    let range = |e: &ShardEntry| e.index_range().unwrap_or((0, 0));
    // Union of index intervals: each group covers one connected run of changed indices.
    let mut items: Vec<(usize, usize, bool, ShardEntry)> = added
        .iter()
        .map(|e| (range(e).0, range(e).1, true, *e))
        .chain(removed.iter().map(|e| (range(e).0, range(e).1, false, *e)))
        .collect();
    items.sort_by_key(|i| (i.0, i.1));
    let mut out: Vec<(Vec<ShardEntry>, Vec<ShardEntry>, usize)> = Vec::new();
    for (start, end, is_new, e) in items {
        match out.last_mut() {
            Some((a, r, reach)) if start < *reach => {
                if is_new {
                    a.push(e);
                } else {
                    r.push(e);
                }
                *reach = (*reach).max(end);
            }
            _ => {
                let (a, r) = if is_new {
                    (vec![e], vec![])
                } else {
                    (vec![], vec![e])
                };
                out.push((a, r, end));
            }
        }
    }
    // Each group's directory after it: the one before, its replaced entries swapped for its new.
    let mut dir: Vec<ShardEntry> = cur.to_vec();
    let mut res = Vec::new();
    for (a, r, _) in &out {
        dir.retain(|e| !r.contains(e));
        dir.extend(a.iter().copied());
        if ShardDir::new(dir.clone()).is_err() {
            // A number naming two ranges on the way: the changed shards swap at once.
            return vec![(
                added.iter().map(|e| e.shard).collect(),
                removed.iter().map(|e| e.shard).collect(),
                new.to_vec(),
            )];
        }
        res.push((
            a.iter().map(|e| e.shard).collect(),
            r.iter().map(|e| e.shard).collect(),
            dir.clone(),
        ));
    }
    if let Some(last) = res.last_mut() {
        // The last group ends at the head's own directory, in its order.
        last.2 = new.to_vec();
    }
    res
}

/// The cost of a whole head: every part's `ram` (the cold part's only with `cold_ok`), the largest
/// `scratch`, and the verify tolerance of each.
pub fn whole_cost(target: &Head, cold_ok: bool) -> (u64, u64, u64) {
    let mut ram = 0u64;
    let mut scratch = 0u64;
    let mut margin = 0u64;
    let mut add = |r: u64, s: u64| {
        ram = ram.saturating_add(r);
        scratch = scratch.max(s);
        margin = margin.saturating_add(tolerance(r));
    };
    for h in target.segment_hints.values() {
        add(h.ram, h.scratch);
    }
    for r in &target.shards {
        add(r.ram, r.scratch);
    }
    for r in &target.ip_shards {
        add(r.ram, r.scratch);
    }
    if cold_ok {
        for r in &target.cold_shards {
            add(r.ram, r.scratch);
        }
    }
    (ram, scratch, margin)
}

/// How a verdict directory that replaces a running one fits (#153 §5.2, #70): the running
/// directory stays resident until the config swaps the new one in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirFit {
    /// It fits beside everything resident, the running directory included.
    Fits,
    /// It fits once readers release retired directories: retried.
    WaitRetired,
    /// It fits only once the running directory it replaces is released: the transient peak
    /// doesn't fit, the steady state does. The set is replaced degraded (§3.5, §3.9): the running
    /// one is detached first and lookups go to the provider until the new one is swapped in.
    Degraded,
    /// It doesn't fit even without the running directory: refused at stage `budget`.
    Over,
}

/// Where a new directory of `size` bytes fits with `free` bytes left within the budget (after
/// every resident bundle and running directory), `retired` of them still held by readers of
/// replaced sets, and `replaced` bytes of the running directory it replaces.
pub fn directory_fit(free: u64, retired: u64, replaced: u64, size: u64) -> DirFit {
    if size <= free.saturating_sub(retired) {
        DirFit::Fits
    } else if size <= free {
        DirFit::WaitRetired
    } else if size <= free.saturating_add(replaced) {
        DirFit::Degraded
    } else {
        DirFit::Over
    }
}

/// What the planner knows of the head a running bundle carries: its segments' ids, from the head
/// cache (`None` when it isn't cached: every segment counts as changed).
#[derive(Clone, Debug, Default)]
pub struct Current<'a> {
    pub bundle: Option<&'a Bundle>,
    pub rich_id: Option<&'a str>,
    pub patterns_id: Option<&'a str>,
}

/// The steps of moving `current` to `target` (`target_id`), from `start` resident bytes, with
/// the layer its head step attaches ([`layer_of`]) unless that plan's peak passes `budget`: then
/// the steps without it, and the layer [`Layer::Refused`].
pub fn plan(
    current: &Current<'_>,
    target: &Head,
    target_id: &str,
    cold_ok: bool,
    start: u64,
    budget: u64,
) -> Plan {
    let fresh = current
        .bundle
        .is_none_or(|b| b.hash_seed() != target.hash_seed || b.name() != target.bundle);
    let layer = match current.bundle {
        Some(b) if !fresh && b.head() != target_id => layer_of(b, target, target_id),
        _ => Layer::None,
    };
    let p = plan_with(current, target, target_id, cold_ok, start, layer);
    if matches!(p.layer, Layer::Attach(_)) && p.peak > budget {
        let why = format!(
            "with it the activation would peak at {} MiB, over the budget of {} MiB",
            p.peak.div_ceil(1 << 20),
            budget >> 20
        );
        return plan_with(
            current,
            target,
            target_id,
            cold_ok,
            start,
            Layer::Refused(NoLayer::Budget, why),
        );
    }
    p
}

pub(super) fn plan_with(
    current: &Current<'_>,
    target: &Head,
    target_id: &str,
    cold_ok: bool,
    start: u64,
    layer: Layer,
) -> Plan {
    let mut steps: Vec<Raw> = Vec::new();
    let fresh = current
        .bundle
        .is_none_or(|b| b.hash_seed() != target.hash_seed || b.name() != target.bundle);
    match current.bundle {
        Some(b) if !fresh => steps_of(b, current, target, target_id, cold_ok, &layer, &mut steps),
        _ => {
            let (ram, scratch, margin) = whole_cost(target, cold_ok);
            // What the bundle runs, but a layer an earlier attempt attached: phase 3 drops that
            // (#153 §3.2), and frees it there.
            let frees = current.bundle.map_or(0, |b| {
                to_u64(b.memory_usage()).saturating_sub(to_u64(b.layer_bytes()))
            });
            steps.push(raw(StepKind::Whole, ram, scratch, margin, frees));
        }
    }
    let mut cur = start;
    let mut peak = start;
    let mut out = Vec::with_capacity(steps.len());
    for Raw {
        kind,
        builds,
        scratch,
        margin,
        frees,
    } in steps
    {
        let margin = if builds == 0 { 0 } else { margin };
        let p = cur
            .saturating_add(builds)
            .saturating_add(scratch)
            .saturating_add(margin);
        peak = peak.max(p);
        cur = cur.saturating_add(builds).saturating_sub(frees);
        out.push(Step {
            kind,
            builds,
            scratch,
            margin,
            frees,
            peak: p,
        });
    }
    Plan {
        steps: out,
        start,
        peak,
        end: cur,
        layer,
    }
}

fn hot_held(b: &Bundle, n: u32) -> Option<(String, u64, u128, u64, u64)> {
    b.hot_shards().iter().find(|s| s.number == n).map(|s| {
        (
            s.base_id().to_owned(),
            s.seq(),
            s.checksum().0,
            to_u64(s.memory_usage()),
            to_u64(s.overlay_bytes()),
        )
    })
}

fn hot_cost(b: &Bundle, r: &ShardRef) -> Option<PartCost> {
    let held = hot_held(b, r.shard);
    part_cost(
        held.as_ref().map(|h| (h.0.as_str(), h.1, h.2, h.3, h.4)),
        &r.base,
        r.base_seq,
        r.seq,
        r.checksum.0,
        &seqs(&r.deltas),
        r.ram,
        r.scratch,
    )
}

fn ip_cost(b: &Bundle, r: &IpShardRef) -> Option<PartCost> {
    let held = b.ip_shards().find(|s| s.id == r.ip_shard).map(|s| {
        (
            s.base_id().to_owned(),
            s.seq(),
            s.checksum().0,
            to_u64(s.memory_usage()),
            to_u64(s.overlay_bytes()),
        )
    });
    part_cost(
        held.as_ref().map(|h| (h.0.as_str(), h.1, h.2, h.3, h.4)),
        &r.base,
        r.base_seq,
        r.seq,
        r.checksum.0,
        &seqs(&r.deltas),
        r.ram,
        r.scratch,
    )
}

fn steps_of(
    b: &Bundle,
    current: &Current<'_>,
    target: &Head,
    target_id: &str,
    cold_ok: bool,
    layer: &Layer,
    steps: &mut Vec<Raw>,
) {
    // The head step: `rich.json` when the parts read another one, and the layer it attaches.
    let rich = target.segment_hint(RICH);
    let new_rich = current.rich_id != target.segment(RICH);
    if b.head() != target_id || new_rich {
        let (ram, scratch) = if new_rich {
            (rich.ram, rich.scratch)
        } else {
            (0, 0)
        };
        let (l_ram, l_scratch, l_margin) = layer.cost();
        steps.push(raw(
            StepKind::Head,
            ram.saturating_add(l_ram),
            scratch.max(l_scratch),
            if ram == 0 { 0 } else { tolerance(ram) }.saturating_add(l_margin),
            0,
        ));
    }
    // Cold: the replaced shards stay in the previous half until the settle.
    let mut settle_frees = 0u64;
    // A cold step installs a previous half (the phase's base), which only the settle drops: the
    // head isn't complete until it does, whatever the step frees.
    let mut cold_steps = false;
    if cold_ok && target.has_cold() {
        match b.cold() {
            Cold::Loaded(cp) => {
                let cur_dir = cp.dir().entries().to_vec();
                let held = |n: u32| {
                    cp.shards().iter().find(|s| s.number == n).map(|s| {
                        (
                            s.base_id().to_owned(),
                            s.seq(),
                            s.checksum().0,
                            to_u64(s.memory_usage()),
                            to_u64(s.overlay_bytes()),
                            s.moving_from.is_none(),
                        )
                    })
                };
                let unchanged_entry = |n: u32| {
                    target
                        .cold_shard_dir
                        .iter()
                        .find(|e| e.shard == n)
                        .is_some_and(|e| cur_dir.contains(e))
                };
                for r in target.cold_shards.iter().filter(|r| unchanged_entry(r.shard)) {
                    let h = held(r.shard).filter(|h| h.5);
                    if let Some(c) = part_cost(
                        h.as_ref().map(|h| (h.0.as_str(), h.1, h.2, h.3, h.4)),
                        &r.base,
                        r.base_seq,
                        r.seq,
                        r.checksum.0,
                        &seqs(&r.deltas),
                        r.ram,
                        r.scratch,
                    ) {
                        settle_frees = settle_frees.saturating_add(c.frees);
                        cold_steps = true;
                        steps.push(raw(StepKind::Cold(r.shard), c.builds, c.scratch, c.margin, 0));
                    }
                }
                for (add, replaces, dir) in groups(&cur_dir, &target.cold_shard_dir) {
                    let refs: Vec<&ShardRef> = add.iter().filter_map(|n| target.cold_shard(*n)).collect();
                    let ram = refs.iter().fold(0u64, |n, r| n.saturating_add(r.ram));
                    let scratch = refs.iter().map(|r| r.scratch).max().unwrap_or(0);
                    let freed = replaces
                        .iter()
                        .filter_map(|n| held(*n))
                        .fold(0u64, |n, h| n.saturating_add(h.3));
                    settle_frees = settle_frees.saturating_add(freed);
                    cold_steps = true;
                    let margin = margins(refs.iter().map(|r| r.ram));
                    steps.push(raw(
                        StepKind::ColdGroup { add, replaces, dir },
                        ram,
                        scratch,
                        margin,
                        0,
                    ));
                }
            }
            Cold::None | Cold::NotLoaded => {
                let ram = target
                    .cold_shards
                    .iter()
                    .fold(0u64, |n, r| n.saturating_add(r.ram));
                let scratch = target.cold_shards.iter().map(|r| r.scratch).max().unwrap_or(0);
                let margin = margins(target.cold_shards.iter().map(|r| r.ram));
                steps.push(raw(StepKind::ColdWhole, ram, scratch, margin, 0));
            }
        }
    }
    // Hot: alone while the entry is unchanged; groups across a split or merge.
    let cur_dir = b.hot_dir().entries().to_vec();
    let alone = |n: u32| {
        target
            .shard_dir
            .iter()
            .find(|e| e.shard == n)
            .is_some_and(|e| cur_dir.contains(e))
    };
    for r in target.shards.iter().filter(|r| alone(r.shard)) {
        // An unchanged shard moves with the head step ([`part_cost`] gives `None`).
        if let Some(c) = hot_cost(b, r) {
            steps.push(raw(
                StepKind::Hot(r.shard),
                c.builds,
                c.scratch,
                c.margin,
                c.frees,
            ));
        }
    }
    for (add, replaces, dir) in groups(&cur_dir, &target.shard_dir) {
        let refs: Vec<&ShardRef> = add.iter().filter_map(|n| target.shard(*n)).collect();
        let ram = refs.iter().fold(0u64, |n, r| n.saturating_add(r.ram));
        let scratch = refs.iter().map(|r| r.scratch).max().unwrap_or(0);
        let frees = replaces
            .iter()
            .filter_map(|n| hot_held(b, *n))
            .fold(0u64, |n, h| n.saturating_add(h.3));
        let margin = margins(refs.iter().map(|r| r.ram));
        steps.push(raw(
            StepKind::HotGroup { add, replaces, dir },
            ram,
            scratch,
            margin,
            frees,
        ));
    }
    // IP shards, then the ones the head drops.
    for r in &target.ip_shards {
        if let Some(c) = ip_cost(b, r) {
            steps.push(raw(
                StepKind::Ip(r.ip_shard),
                c.builds,
                c.scratch,
                c.margin,
                c.frees,
            ));
        }
    }
    let keep: BTreeSet<IpShardId> = target.ip_shards.iter().map(|r| r.ip_shard).collect();
    for s in b.ip_shards().filter(|s| !keep.contains(&s.id)) {
        steps.push(raw(StepKind::IpRemove(s.id), 0, 0, 0, to_u64(s.memory_usage())));
    }
    // patterns.bin, when it changes.
    if current.patterns_id != target.segment(PATTERNS) {
        let h = target.segment_hint(PATTERNS);
        let frees = to_u64(b.patterns().patterns.memory_usage());
        steps.push(raw(StepKind::Patterns, h.ram, h.scratch, tolerance(h.ram), frees));
    }
    // The settle frees the previous cold half (and an old rich.json no part reads any more).
    let old_rich = if new_rich {
        to_u64(b.patterns().rich.memory_usage())
    } else {
        0
    };
    let has_previous = matches!(b.cold(), Cold::Loaded(cp) if cp.previous().is_some());
    let settles = (cold_ok && target.has_cold() && (cold_steps || has_previous))
        || (!target.has_cold() && !matches!(b.cold(), Cold::None));
    if settles || old_rich > 0 {
        let cold_bytes = if !target.has_cold() {
            match b.cold() {
                Cold::Loaded(cp) => to_u64(cp.memory_usage()),
                _ => 0,
            }
        } else {
            settle_frees
        };
        steps.push(raw(
            StepKind::ColdSettle,
            0,
            0,
            0,
            cold_bytes.saturating_add(old_rich),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use picket_bundle::alloc::Allowance;
    use picket_bundle::compile::{
        BuildOptions, BuiltBundle, CompileOptions, build, compile_rules, load_bundle,
    };
    use picket_bundle::overrides::OverridesPart;
    use picket_rules::formats::{DomainsAs, Format, ParseConfig, parse_lines};

    fn built_as(purpose: BundlePurpose, lines: &[&str]) -> BuiltBundle {
        let cfg = ParseConfig::new(Format::Adblock, DomainsAs::Exact, jiff::Timestamp::now());
        let mut rules = Vec::new();
        parse_lines(lines.join("\n").as_bytes(), &cfg, |e| rules.push(e.rule)).unwrap();
        let c = compile_rules(&rules, &CompileOptions::new(purpose, None));
        build(&c, &BuildOptions::new("b", purpose)).unwrap()
    }

    fn built(lines: &[&str]) -> BuiltBundle {
        built_as(BundlePurpose::Block, lines)
    }

    /// The bundle running `b` whole, and its head id.
    fn running(b: &BuiltBundle) -> (Bundle, String) {
        let (bytes, id) = b.head.to_blob();
        let bundle = load_bundle(&bytes, &b.blobs, None, picket_bundle::patterns::DEFAULT_BUDGET).unwrap();
        (bundle, id)
    }

    fn id_of(b: &BuiltBundle) -> String {
        b.head.to_blob().1
    }

    /// `b`'s overrides as the layer part of head `id`.
    fn part(b: &BuiltBundle, id: &str) -> OverridesPart {
        let o = b.head.overrides.as_ref().unwrap();
        OverridesPart::load_within(
            id.into(),
            o,
            &b.blobs[&o.blob],
            b.head.hash_seed,
            &Allowance::unlimited(),
        )
        .unwrap()
    }

    fn heads(l: &Layer) -> Vec<String> {
        match l {
            Layer::Attach(v) => v.iter().map(|(h, _)| h.to_string()).collect(),
            other => panic!("not an attach: {other:?}"),
        }
    }

    /// #153 §3.2, step 5: the fast path, a layer per differing file, one already attached kept
    /// or extended, and the refusals.
    #[test]
    fn the_layer_a_head_step_needs() {
        let o = built(&["||a.test^", "@@||b.a.test^", "||anchor.test^"]);
        let (bo, o_id) = running(&o);
        // A block-only edit keeps the file: the fast path.
        let same = built(&["||a.test^", "@@||b.a.test^", "||anchor.test^", "||c.test^"]);
        assert_eq!(same.head.overrides, o.head.overrides);
        assert_eq!(layer_of(&bo, &same.head, &id_of(&same)), Layer::None);
        // An exception removed: O's file and T's.
        let t = built(&["||a.test^", "||anchor.test^"]);
        let t_id = id_of(&t);
        let l = layer_of(&bo, &t.head, &t_id);
        assert_eq!(heads(&l), vec![o_id.clone(), t_id.clone()]);
        assert_eq!(
            l.ram(),
            o.head.overrides.as_ref().unwrap().ram + t.head.overrides.as_ref().unwrap().ram
        );
        // The head step attaches it, then a later head with T's file needs nothing more, and one
        // with a new file adds only it.
        let layered = bo
            .with_overrides(vec![part(&o, &o_id)])
            .unwrap()
            .with_head(&t.head, t_id.as_str().into())
            .unwrap()
            .with_overrides(vec![part(&t, &t_id)])
            .unwrap();
        let t2 = built(&["||a.test^", "||anchor.test^", "||d.test^"]);
        assert_eq!(t2.head.overrides, t.head.overrides);
        assert_eq!(layer_of(&layered, &t2.head, &id_of(&t2)), Layer::Kept);
        let t3 = built(&["||a.test^", "@@||e.a.test^", "||anchor.test^"]);
        assert_eq!(
            heads(&layer_of(&layered, &t3.head, &id_of(&t3))),
            vec![id_of(&t3)]
        );
        // A head of V holding answers attaches no new layer.
        let rw = built(&["||a.test^", "@@||b.a.test^", "||r.test^$dnsrewrite=192.0.2.9"]);
        let (brw, _) = running(&rw);
        let rw2 = built(&["||a.test^", "||r.test^$dnsrewrite=192.0.2.9"]);
        assert!(rw.head.has_answers);
        assert!(matches!(
            layer_of(&brw, &rw2.head, &id_of(&rw2)),
            Layer::Refused(NoLayer::Answers, _)
        ));
        // Past the layer's pattern budget.
        let mut big = t.head.clone();
        big.overrides.as_mut().unwrap().pattern_cost = u64::MAX / 4;
        assert!(
            matches!(layer_of(&bo, &big, &t_id), Layer::Refused(NoLayer::Budget, _)),
            "{:?}",
            layer_of(&bo, &big, &t_id)
        );
        // An allow bundle has none (union mode is step 6).
        let a1 = built_as(BundlePurpose::Allow, &["||a.test^"]);
        let a2 = built_as(BundlePurpose::Allow, &["||a.test^", "||b.test^"]);
        let (ba, _) = running(&a1);
        assert_eq!(layer_of(&ba, &a2.head, &id_of(&a2)), Layer::None);
        // Nor does any change of purpose, block to lookup scope included.
        let scope = built_as(BundlePurpose::LookupScope, &["||a.test^"]);
        assert_ne!(scope.head.overrides, o.head.overrides);
        assert_eq!(layer_of(&bo, &scope.head, &id_of(&scope)), Layer::None);
    }

    /// #261 item 13: a running bundle replaced whole (a new hash seed) frees what it runs but
    /// the layer an earlier attempt attached, which phase 3 drops and frees. (It freed the layer
    /// too, so with phase 3's the layer was freed twice.)
    #[test]
    fn a_whole_replacement_frees_its_layer_once() {
        let o = built(&["||a.test^", "@@||b.a.test^", "||anchor.test^"]);
        let (bo, o_id) = running(&o);
        let layered = bo.with_overrides(vec![part(&o, &o_id)]).unwrap();
        assert!(layered.layer_bytes() > 0);
        let mut t = built(&["||a.test^", "||anchor.test^"]);
        t.head.hash_seed ^= 1;
        let current = Current {
            bundle: Some(&layered),
            rich_id: None,
            patterns_id: None,
        };
        let p = plan_with(&current, &t.head, &id_of(&t), false, 0, Layer::None);
        let [whole] = &p.steps[..] else {
            panic!("{:?}", p.steps)
        };
        assert_eq!(whole.kind, StepKind::Whole);
        assert_eq!(
            whole.frees,
            to_u64(layered.memory_usage()) - to_u64(layered.layer_bytes())
        );
    }

    /// The layer counts in the head step and stays resident; a plan whose peak passes the budget
    /// with it refuses it and plans the steps without.
    #[test]
    fn a_layer_over_the_budget_is_refused_and_planned_without() {
        let o = built(&["||a.test^", "@@||b.a.test^", "||anchor.test^"]);
        let (bo, _) = running(&o);
        let t = built(&["||a.test^", "||anchor.test^"]);
        let t_id = id_of(&t);
        let current = Current {
            bundle: Some(&bo),
            rich_id: None,
            patterns_id: None,
        };
        let start = to_u64(bo.memory_usage());
        let with = plan(&current, &t.head, &t_id, false, start, u64::MAX);
        assert!(matches!(with.layer, Layer::Attach(_)));
        let head = |p: &Plan| {
            p.steps
                .iter()
                .find(|s| s.kind == StepKind::Head)
                .cloned()
                .unwrap()
        };
        let without = plan_with(&current, &t.head, &t_id, false, start, Layer::None);
        assert_eq!(head(&with).builds, head(&without).builds + with.layer.ram());
        assert_eq!(
            with.end,
            without.end + with.layer.ram(),
            "resident until the config swap"
        );
        let refused = plan(&current, &t.head, &t_id, false, start, with.peak - 1);
        assert!(
            matches!(refused.layer, Layer::Refused(NoLayer::Budget, ref w) if w.contains("peak")),
            "{:?}",
            refused.layer
        );
        assert_eq!(refused.steps, without.steps);
        // No head step, no layer: a retried attempt finds it done.
        let moved = bo.with_head(&t.head, t_id.as_str().into()).unwrap();
        let retry = plan(
            &Current {
                bundle: Some(&moved),
                ..current
            },
            &t.head,
            &t_id,
            false,
            start,
            u64::MAX,
        );
        assert_eq!(retry.layer, Layer::None);
    }

    fn e(prefix: u32, bits: u8, shard: u32) -> ShardEntry {
        ShardEntry {
            prefix,
            prefix_bits: bits,
            shard,
        }
    }

    #[test]
    fn a_split_is_one_group_per_replaced_range() {
        // Two shards; the first splits in two, the second in four.
        let cur = vec![e(0, 1, 1), e(1, 1, 2)];
        let new = vec![
            e(0, 2, 3),
            e(1, 2, 4),
            e(4, 3, 5),
            e(5, 3, 6),
            e(6, 3, 7),
            e(7, 3, 8),
        ];
        let g = groups(&cur, &new);
        assert_eq!(g.len(), 2);
        assert_eq!((g[0].0.clone(), g[0].1.clone()), (vec![3, 4], vec![1]));
        assert_eq!((g[1].0.clone(), g[1].1.clone()), (vec![5, 6, 7, 8], vec![2]));
        ShardDir::new(g[0].2.clone()).unwrap();
        assert_eq!(g[1].2, new);
    }

    #[test]
    fn a_merge_and_a_reused_number() {
        let cur = vec![e(0, 1, 1), e(2, 2, 2), e(3, 2, 3)];
        let new = vec![e(0, 1, 1), e(1, 1, 4)];
        let g = groups(&cur, &new);
        assert_eq!(g, vec![(vec![4], vec![2, 3], new.clone())]);
        // Shard 2 names another range in the new directory: everything changed swaps at once.
        let new2 = vec![e(0, 1, 2), e(1, 1, 1)];
        let g = groups(&cur, &new2);
        assert_eq!(g.len(), 1);
        assert_eq!(g[0].2, new2);
    }

    #[test]
    fn a_directory_replacement_over_the_peak_degrades() {
        const MIB: u64 = 1 << 20;
        // 9 MiB running, 9 MiB replacement, 16 MiB budget: 7 MiB free beside the running one.
        assert_eq!(directory_fit(7 * MIB, 0, 9 * MIB, 9 * MIB), DirFit::Degraded);
        assert_eq!(directory_fit(9 * MIB, 0, 9 * MIB, 9 * MIB), DirFit::Fits);
        assert_eq!(directory_fit(9 * MIB, 1, 9 * MIB, 9 * MIB), DirFit::WaitRetired);
        assert_eq!(directory_fit(7 * MIB, 0, 9 * MIB, 17 * MIB), DirFit::Over);
        assert_eq!(directory_fit(7 * MIB, 0, 0, 9 * MIB), DirFit::Over);
    }

    #[test]
    fn part_costs() {
        // Unchanged: nothing to do. A continuation shares the base. A new base replaces all.
        assert!(part_cost(Some(("b", 2, 7, 100, 10)), "b", 0, 2, 7, &[1, 2], 120, 5).is_none());
        let c = part_cost(Some(("b", 1, 7, 100, 10)), "b", 0, 2, 9, &[1, 2], 120, 5).unwrap();
        assert_eq!((c.builds, c.frees), (30, 10));
        let c = part_cost(Some(("a", 1, 7, 100, 10)), "b", 0, 2, 9, &[1, 2], 120, 5).unwrap();
        assert_eq!((c.builds, c.frees), (120, 100));
    }

    /// Each built part is checked against its own `ram` (`load::check_ram`), so a step's margin
    /// is the sum of each part's tolerance, never the tolerance of their sum; a continuation's is
    /// its whole `ram`'s, not only what it builds.
    #[test]
    fn the_margin_is_each_parts_tolerance() {
        const KIB: u64 = 1 << 10;
        let c = part_cost(
            Some(("b", 1, 7, 900 * KIB, 10)),
            "b",
            0,
            2,
            9,
            &[1, 2],
            1000 * KIB,
            5,
        )
        .unwrap();
        assert_eq!(c.builds, 100 * KIB + 10);
        assert_eq!(c.margin, tolerance(1000 * KIB));
        // Three 10 KiB shards of a group: 4 KiB each, where the tolerance of 30 KiB is 4 KiB.
        assert_eq!(margins([10 * KIB; 3]), 12 * KIB);
        assert_eq!(tolerance(30 * KIB), 4 * KIB);
    }
}
