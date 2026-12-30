//! Batches (#153 §3.5, §3.7, §5.2; step 4b): runs of consecutive steps of the object, each built
//! unpublished and published at once, cut by the free headroom.
//!
//! - **Forward peak:** the resident memory when the batch starts, every new part of its steps,
//!   their largest `scratch` and each part's verify tolerance (the step margins). The parts it
//!   replaces are freed once it is published.
//! - **Revert peak:** undoing the batch builds O's parts over the state after it: that resident
//!   memory, plus O's `ram` of each replaced part not still in memory, their largest O `scratch`
//!   and each one's tolerance ([`super::object::Undo`], from O's hints). A part still in memory (a
//!   union's retained version, a cold previous half) costs nothing. A batch holding the staged step
//!   has none: its publication is the commit point.
//! - **Cutting:** a batch's first step only has to fit going forward. A further step joins while
//!   both peaks plus [`reserve`] fit the budget. A first step whose undo doesn't fit is still taken,
//!   alone, with [`RevertHeadroom`] (§3.5, the lead's decision): the attempt stays normal.
//! - **Detaching:** running verdict directories the plan detaches go before the staged step,
//!   which then starts a batch of its own.
//! - **Re-planning** ([`replan`]): a batch's replaced parts held past the shared `wait_freed`
//!   deadline stay counted, and the batches after it are cut again with them (§3.5 "Freeing").

use std::ops::Range;

use super::object::{At, ObjectPlan, ObjectStep, Phase, Refusal};

const MIB: u64 = 1 << 20;

/// The batch reserve, as a percentage of `bundle_budget_mib` (#153 §5.2, §7 item 1).
pub const BATCH_RESERVE_PERCENT: u64 = 2;

/// `BATCH_RESERVE`: the margin a step joining a batch leaves beside its peaks.
pub fn reserve(budget: u64) -> u64 {
    budget.saturating_mul(BATCH_RESERVE_PERCENT) / 100
}

/// A step taken although undoing it doesn't fit (#153 §3.5; `activation_unstaged`'s
/// `revert_headroom`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevertHeadroom {
    pub step: String,
    pub forward: u64,
    /// `u64::MAX` when a replaced part's head isn't known.
    pub revert: u64,
    /// The free headroom the batch starts with.
    pub headroom: u64,
}

/// One batch of the object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Batch {
    /// Its steps, by index into [`ObjectPlan::steps`].
    pub steps: Range<usize>,
    /// The resident memory when it starts.
    pub start: u64,
    pub peak: u64,
    /// The peak of undoing it (`None`: it holds the staged step, the commit point; `u64::MAX`:
    /// a replaced part's head isn't known).
    pub revert_peak: Option<u64>,
    /// The resident memory once it is published and what it replaces is freed.
    pub end: u64,
    pub revert_headroom: Option<RevertHeadroom>,
}

impl Batch {
    /// Its peak from `resident` bytes in place of those planned, once the directories that `plan` detaches
    /// for its staged step are gone.
    pub fn peak_from(&self, plan: &ObjectPlan, resident: u64) -> u64 {
        let first = plan.steps.get(self.steps.start);
        let staged = first.is_some_and(|st| st.phase == Phase::Staged);
        let freed = plan
            .detach
            .iter()
            .filter(|_| staged)
            .fold(0u64, |n, d| n.saturating_add(d.2));
        resident
            .saturating_sub(freed)
            .saturating_add(self.peak.saturating_sub(self.start))
    }
}

/// A run of steps' sums.
#[derive(Clone, Copy, Default)]
struct Sums {
    builds: u64,
    scratch: u64,
    margin: u64,
    frees: u64,
    undo_ram: u64,
    undo_scratch: u64,
    undo_margin: u64,
    unknown: bool,
    staged: bool,
}

impl Sums {
    fn with(mut self, st: &ObjectStep) -> Sums {
        self.builds = self.builds.saturating_add(st.builds);
        self.scratch = self.scratch.max(st.scratch);
        self.margin = self.margin.saturating_add(st.margin);
        self.frees = self.frees.saturating_add(st.frees);
        self.undo_ram = self.undo_ram.saturating_add(st.undo.ram);
        self.undo_scratch = self.undo_scratch.max(st.undo.scratch);
        self.undo_margin = self.undo_margin.saturating_add(st.undo.margin);
        self.unknown |= !st.undo.unknown.is_empty();
        self.staged |= st.phase == Phase::Staged;
        self
    }

    fn peak(&self, start: u64) -> u64 {
        start
            .saturating_add(self.builds)
            .saturating_add(self.scratch)
            .saturating_add(self.margin)
    }

    fn end(&self, start: u64) -> u64 {
        start.saturating_add(self.builds).saturating_sub(self.frees)
    }

    fn revert(&self, start: u64) -> Option<u64> {
        if self.staged {
            None
        } else if self.unknown {
            Some(u64::MAX)
        } else {
            Some(
                self.end(start)
                    .saturating_add(self.undo_ram)
                    .saturating_add(self.undo_scratch)
                    .saturating_add(self.undo_margin),
            )
        }
    }
}

fn batch(steps: &[ObjectStep], range: Range<usize>, start: u64) -> Batch {
    let run = steps.get(range.clone()).unwrap_or_default();
    let sums = run.iter().fold(Sums::default(), Sums::with);
    Batch {
        steps: range,
        start,
        peak: sums.peak(start),
        revert_peak: sums.revert(start),
        end: sums.end(start),
        revert_headroom: None,
    }
}

/// The whole sequence as one batch (everything fits at once, #153 §3.5).
pub fn whole(start: u64, steps: &[ObjectStep]) -> Batch {
    batch(steps, 0..steps.len(), start)
}

/// Cuts `steps` into batches from `start` resident bytes (#153 §3.5, §5.2). Each step fits going
/// forward on its own (the planner checked); `detach`: the running directories detached before
/// the staged step, as (provider, head, bytes).
pub fn batches(
    start: u64,
    steps: &[ObjectStep],
    budget: u64,
    reserve: u64,
    detach: &[(String, String, u64)],
) -> Vec<Batch> {
    cut(start, steps, 0, budget, reserve, detach)
}

/// Each step of `steps` from `from` its own batch, from `start` resident bytes: the
/// publications of the step-by-step executor, which a cautious activation runs (an attempt on
/// targets the edge didn't live through, #56), as do the tests of single steps (the testkit's
/// `step_by_step`). A step whose undo doesn't fit `budget` has its `revert_headroom`, as
/// in [`batches`].
pub fn single(
    start: u64,
    steps: &[ObjectStep],
    from: usize,
    budget: u64,
    detach: &[(String, String, u64)],
) -> Vec<Batch> {
    let freed = detach.iter().fold(0u64, |n, d| n.saturating_add(d.2));
    let mut out = Vec::new();
    let mut r = start;
    for (i, st) in steps.iter().enumerate().skip(from) {
        if st.phase == Phase::Staged {
            r = r.saturating_sub(freed);
        }
        let mut b = batch(steps, i..i.saturating_add(1), r);
        b.revert_headroom = over_headroom(st, &b, budget);
        r = b.end;
        out.push(b);
    }
    out
}

/// The `revert_headroom` of batch `b` (its first step `first`): set when undoing that step alone
/// doesn't fit `budget`, the step then taken alone (#153 §3.5).
fn over_headroom(first: &ObjectStep, b: &Batch, budget: u64) -> Option<RevertHeadroom> {
    let alone = Sums::default().with(first).revert(b.start);
    if alone.is_none_or(|p| p <= budget) {
        return None;
    }
    Some(RevertHeadroom {
        step: first.name().to_string(),
        forward: b.peak,
        revert: alone.unwrap_or(0),
        headroom: budget.saturating_sub(b.start),
    })
}

fn cut(
    start: u64,
    steps: &[ObjectStep],
    from: usize,
    budget: u64,
    reserve: u64,
    detach: &[(String, String, u64)],
) -> Vec<Batch> {
    let freed = detach.iter().fold(0u64, |n, d| n.saturating_add(d.2));
    let mut out = Vec::new();
    let mut r = start;
    let mut i = from;
    while let Some(first) = steps.get(i) {
        if first.phase == Phase::Staged {
            r = r.saturating_sub(freed);
        }
        let mut sums = Sums::default().with(first);
        let mut j = i.saturating_add(1);
        let alone_revert = sums.revert(r);
        let undo_fits = alone_revert.is_none_or(|p| p <= budget);
        if undo_fits {
            while let Some(next) = steps.get(j) {
                if next.phase == Phase::Staged && !detach.is_empty() {
                    break;
                }
                let joined = sums.with(next);
                let forward = joined.peak(r).saturating_add(reserve) <= budget;
                let revert = joined
                    .revert(r)
                    .is_none_or(|p| p.saturating_add(reserve) <= budget);
                if !(forward && revert) {
                    break;
                }
                sums = joined;
                j = j.saturating_add(1);
            }
        }
        let mut b = batch(steps, i..j, r);
        if !undo_fits {
            b.revert_headroom = over_headroom(first, &b, budget);
        }
        r = b.end;
        i = j;
        out.push(b);
    }
    out
}

/// Re-plans the steps of `plan` from step `from` on (#153 §3.5 "Freeing", §5.5), the steps before
/// it having run: `start` is the memory resident now, `lingering` bytes of it parts they replaced
/// that are still held past the shared `wait_freed` deadline, so the rest start that much higher.
/// A step that no longer fits fails the attempt there, which then reverts (§3.7): the refusal
/// names it.
pub fn replan(
    plan: &ObjectPlan,
    from: usize,
    start: u64,
    lingering: u64,
) -> Result<Vec<Batch>, Box<Refusal>> {
    let freed = plan.detach.iter().fold(0u64, |n, d| n.saturating_add(d.2));
    let mut r = start;
    for st in plan.steps.get(from..).unwrap_or_default() {
        if st.phase == Phase::Staged {
            r = r.saturating_sub(freed);
        }
        let p = r
            .saturating_add(st.builds)
            .saturating_add(st.scratch)
            .saturating_add(st.margin);
        if p > plan.budget {
            return Err(Box::new(Refusal {
                step: Some(st.name()),
                peak: p,
                budget: plan.budget,
                reason: st.name().text(format!(
                    " would peak at {} MiB with {} MiB of replaced parts held past wait_freed, \
                     over the budget of {} MiB",
                    p.div_ceil(MIB),
                    lingering.div_ceil(MIB),
                    plan.budget >> 20
                )),
                // Mid-attempt: the attempt fails as the config's, and reverts.
                at: At::Config,
            }));
        }
        r = r.saturating_add(st.builds).saturating_sub(st.frees);
    }
    if plan.step_by_step {
        return Ok(single(start, &plan.steps, from, plan.budget, &plan.detach));
    }
    Ok(cut(
        start,
        &plan.steps,
        from,
        plan.budget,
        plan.reserve,
        &plan.detach,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundles::plan::StepKind;
    use crate::bundles::plan::object::{Outcome, Undo};

    /// A step of bundle `b` building `builds` MiB and freeing `frees` MiB, with no margin.
    fn step(phase: Phase, builds: u64, frees: u64) -> ObjectStep {
        let mut s = ObjectStep::new(phase, Some("b".into()), Some(StepKind::Hot(0)));
        s.builds = builds * MIB;
        s.frees = frees * MIB;
        s
    }

    /// The same, undone by rebuilding `undo` MiB of O's parts with `scratch` MiB of O's scratch.
    fn undone(phase: Phase, builds: u64, frees: u64, undo: u64, scratch: u64) -> ObjectStep {
        let mut s = step(phase, builds, frees);
        s.undo = Undo {
            ram: undo * MIB,
            scratch: scratch * MIB,
            margin: 0,
            unknown: Vec::new(),
        };
        s
    }

    fn ranges(b: &[Batch]) -> Vec<Range<usize>> {
        b.iter().map(|b| b.steps.clone()).collect()
    }

    #[test]
    fn the_reserve_is_two_percent_of_the_budget() {
        assert_eq!(reserve(100 * MIB), 2 * MIB);
        assert_eq!(reserve(384 * MIB), 384 * MIB / 50);
        assert_eq!(reserve(u64::MAX), u64::MAX / 100);
    }

    /// One batch when everything fits; one step each at the least, a lone first step needing no
    /// reserve.
    #[test]
    fn batches_by_headroom() {
        let budget = 100 * MIB;
        let r = reserve(budget);
        let small: Vec<ObjectStep> = (0..4).map(|_| step(Phase::Tier2, 5, 5)).collect();
        let b = batches(10 * MIB, &small, budget, r, &[]);
        assert_eq!(ranges(&b), vec![0..4]);
        assert_eq!(b[0].peak, 30 * MIB);
        assert_eq!(b[0].end, 10 * MIB);
        // Two together pass the budget with the reserve: one each.
        let big: Vec<ObjectStep> = (0..3).map(|_| step(Phase::Tier2, 45, 45)).collect();
        let b = batches(10 * MIB, &big, budget, r, &[]);
        assert_eq!(ranges(&b), vec![0..1, 1..2, 2..3]);
        assert!(b.iter().all(|b| b.start == 10 * MIB && b.peak == 55 * MIB));
        // Exactly at the budget alone, which the reserve would refuse a joining step.
        let edge = vec![step(Phase::Tier2, 90, 90), step(Phase::Tier2, 1, 1)];
        let b = batches(10 * MIB, &edge, budget, r, &[]);
        assert_eq!(ranges(&b), vec![0..1, 1..2]);
        assert_eq!(b[0].peak, budget);
        // A step joins while the peak plus the reserve fits: 10 + 44 + 44 + 2 = 100.
        let fit = vec![step(Phase::Tier2, 44, 44), step(Phase::Tier2, 44, 44)];
        assert_eq!(ranges(&batches(10 * MIB, &fit, budget, r, &[])), vec![0..2]);
        let over = vec![step(Phase::Tier2, 44, 44), step(Phase::Tier2, 45, 45)];
        assert_eq!(
            ranges(&batches(10 * MIB, &over, budget, r, &[])),
            vec![0..1, 1..2]
        );
    }

    /// A batch may span the end of tier 1 and the start of tier 2 (§3.5): its publication has
    /// every allow bundle at the target.
    #[test]
    fn a_batch_spans_the_tier_boundary() {
        let budget = 100 * MIB;
        let steps = vec![
            step(Phase::Begin, 0, 0),
            step(Phase::Tier1, 25, 0),
            step(Phase::Tier1, 25, 0),
            step(Phase::Tier2, 25, 25),
            step(Phase::Tier2, 25, 25),
            step(Phase::Staged, 1, 50),
        ];
        let b = batches(10 * MIB, &steps, budget, reserve(budget), &[]);
        assert_eq!(ranges(&b), vec![0..4, 4..6]);
        let phases: Vec<Phase> = steps[b[0].steps.clone()].iter().map(|s| s.phase).collect();
        assert!(phases.contains(&Phase::Tier1) && phases.contains(&Phase::Tier2));
        // The retained versions stay resident until phase 3 frees them.
        assert_eq!(b[0].end, 10 * MIB + 75 * MIB - 25 * MIB);
    }

    /// The revert peak is the state after the batch plus O's parts it replaced from O's hints;
    /// a part still in memory costs nothing; a larger O scratch narrows the batch.
    #[test]
    fn revert_peaks_from_os_hints() {
        let budget = 100 * MIB;
        let r = reserve(budget);
        let steps = vec![
            undone(Phase::Tier2, 10, 10, 9, 3),
            undone(Phase::Tier2, 10, 10, 8, 4),
        ];
        let b = batches(10 * MIB, &steps, budget, r, &[]);
        assert_eq!(ranges(&b), vec![0..2]);
        // After it: 10 MiB; undoing rebuilds 9 + 8 MiB of O's parts with O's largest scratch.
        assert_eq!(b[0].revert_peak, Some((10 + 9 + 8 + 4) * MIB));
        // A union's retained version (or a cold previous half) is reused: nothing to rebuild.
        let kept = vec![step(Phase::Tier1, 10, 0), step(Phase::Tier1, 10, 0)];
        let b = batches(10 * MIB, &kept, budget, r, &[]);
        assert_eq!(b[0].revert_peak, Some(30 * MIB));
        // O's scratch (its rich.json, say) larger than T's: both fit going forward together, and
        // undoing either alone fits, but undoing both doesn't.
        let wide = vec![
            undone(Phase::Tier2, 10, 10, 9, 75),
            undone(Phase::Tier2, 10, 10, 9, 3),
        ];
        let b = batches(10 * MIB, &wide, budget, r, &[]);
        assert_eq!(ranges(&b), vec![0..1, 1..2]);
        assert_eq!(b[0].revert_peak, Some((10 + 9 + 75) * MIB));
        assert_eq!(b[1].revert_peak, Some((10 + 9 + 3) * MIB));
        assert!(b.iter().all(|b| b.revert_headroom.is_none()));
    }

    /// A step whose undo can't fit is still taken, alone, with `revert_headroom`; one whose
    /// replaced parts' head isn't known can't be costed, so it is taken the same way.
    #[test]
    fn a_step_whose_undo_cant_fit_is_taken_with_revert_headroom() {
        let budget = 100 * MIB;
        let r = reserve(budget);
        let steps = vec![
            step(Phase::Tier2, 1, 1),
            undone(Phase::Tier2, 10, 10, 9, 95),
            step(Phase::Tier2, 1, 1),
        ];
        let b = batches(10 * MIB, &steps, budget, r, &[]);
        assert_eq!(ranges(&b), vec![0..1, 1..2, 2..3]);
        let rh = b[1].revert_headroom.as_ref().unwrap();
        assert_eq!(rh.forward, 20 * MIB);
        assert_eq!(rh.revert, (10 + 9 + 95) * MIB);
        assert_eq!(rh.headroom, 90 * MIB);
        assert_eq!(rh.step, "bundle b shards/0");
        let mut unknown = step(Phase::Tier2, 1, 1);
        unknown.undo.unknown.push("o-head".into());
        let b = batches(
            10 * MIB,
            &[step(Phase::Tier2, 1, 1), unknown, step(Phase::Tier2, 1, 1)],
            budget,
            r,
            &[],
        );
        assert_eq!(ranges(&b), vec![0..1, 1..2, 2..3]);
        assert_eq!(b[1].revert_peak, Some(u64::MAX));
        assert_eq!(b[1].revert_headroom.as_ref().unwrap().revert, u64::MAX);
    }

    /// The staged step's batch is the commit point: no revert, so only its forward peak counts.
    /// Detached directories go before it, in a batch of its own.
    #[test]
    fn the_staged_step_is_the_commit_point() {
        let budget = 100 * MIB;
        let r = reserve(budget);
        let steps = vec![undone(Phase::Tier2, 10, 10, 9, 80), step(Phase::Staged, 10, 30)];
        let b = batches(10 * MIB, &steps, budget, r, &[]);
        assert_eq!(ranges(&b), vec![0..2]);
        assert_eq!(b[0].revert_peak, None);
        let detach = vec![("vp".to_owned(), "set".to_owned(), 30 * MIB)];
        let steps = vec![step(Phase::Tier2, 10, 10), step(Phase::Staged, 50, 0)];
        let b = batches(40 * MIB, &steps, budget, r, &detach);
        assert_eq!(ranges(&b), vec![0..1, 1..2]);
        assert_eq!(b[1].start, 10 * MIB);
    }

    fn plan_of(steps: Vec<ObjectStep>, start: u64, budget: u64) -> ObjectPlan {
        let reserve = reserve(budget);
        let batches = batches(start, &steps, budget, reserve, &[]);
        ObjectPlan {
            modes: Default::default(),
            tainted: Default::default(),
            steps,
            batches,
            outcome: Outcome::Normal,
            start,
            budget,
            reserve,
            steady: start,
            overlays: 0,
            overlay_budget: 0,
            detach: Vec::new(),
            bare: Vec::new(),
            unkept: Vec::new(),
            staged_sets: false,
            all_at_once: false,
            step_by_step: false,
        }
    }

    /// A batch's replaced parts held past the deadline stay counted: the batches after it are cut
    /// again from higher up, and a step that no longer fits fails the attempt there (§3.5, §5.5).
    #[test]
    fn a_wait_freed_past_its_deadline_replans_the_next_batches() {
        let budget = 100 * MIB;
        let steps: Vec<ObjectStep> = (0..5).map(|_| step(Phase::Tier2, 20, 20)).collect();
        let plan = plan_of(steps, 10 * MIB, budget);
        assert_eq!(ranges(&plan.batches), vec![0..4, 4..5]);
        assert_eq!(replan(&plan, 0, 10 * MIB, 0).unwrap(), plan.batches);
        // The first batch, four steps, ran; 30 MiB of the 80 MiB it replaced are still held. The
        // rest is cut from step 4 (not from batch 4) and from what is resident.
        let again = replan(&plan, 4, 40 * MIB, 30 * MIB).unwrap();
        assert_eq!(ranges(&again), vec![4..5]);
        assert_eq!(again[0].start, 40 * MIB);
        // With 75 MiB held, step 4 no longer fits: the attempt fails there and reverts.
        let e = replan(&plan, 4, 85 * MIB, 75 * MIB).unwrap_err();
        assert_eq!(
            e.step.map(|s| s.to_string()).as_deref(),
            Some("bundle b shards/0")
        );
        assert_eq!(e.peak, 105 * MIB);
        assert!(e.reason.contains("wait_freed"), "{}", e.reason);
        // Held parts narrow the batches still to come.
        let steps: Vec<ObjectStep> = (0..4).map(|_| step(Phase::Tier2, 20, 20)).collect();
        let mut plan = plan_of(steps, 10 * MIB, budget);
        plan.batches = batches(10 * MIB, &plan.steps[..1], budget, plan.reserve, &[]);
        plan.batches
            .extend(cut(10 * MIB, &plan.steps, 1, budget, plan.reserve, &[]));
        assert_eq!(ranges(&plan.batches), vec![0..1, 1..4]);
        let again = replan(&plan, 1, 50 * MIB, 40 * MIB).unwrap();
        assert_eq!(ranges(&again), vec![1..3, 3..4]);
        // A second re-plan cuts from where the first's batches got to, every part still held
        // counted (the first's 40 MiB and the next batch's 30 MiB), not from the original batches.
        let after = replan(&plan, 3, 80 * MIB, 70 * MIB).unwrap();
        assert_eq!(ranges(&after), vec![3..4]);
        assert_eq!(after[0].start, 80 * MIB);
    }
}
