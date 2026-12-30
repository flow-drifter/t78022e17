//! What the edge's `status` counts of its activations since it started (#153 §7): attempts by how
//! their plan runs, batches per activation, taints by reason, reverts, resumes,
//! `recovery_unavailable` and `activation_unstaged` by reason. Per boot, in memory only.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::Serialize;

use super::plan::object::{ObjectPlan, Outcome};
use super::plan::taint::Taint;

/// The activations' counts (`status.activations`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Counts {
    /// Attempts by how their plan runs: `one_batch` (a single batch, whether or not phase 3
    /// builds staged work), `several` (multiple batches before the config swap, with no staged
    /// bundle or verdict-directory build), `staged` (multiple batches, and a staged group or
    /// verdict directory built for the swap), `degraded` (§3.9) or `refused`. An attempt whose
    /// plan waits isn't counted.
    pub by_mode: BTreeMap<&'static str, u64>,
    /// Completed activations by the publications they made: `1`, `2`, `3-4`, `5-8`, `9-16`,
    /// `17+`.
    pub batches: BTreeMap<&'static str, u64>,
    /// The counted attempts' tainted profiles, by reason (#153 §3.3's rules): `global_field`,
    /// `profile_field`, `upstream`, `bundle_class`, `answer_rule`, `pattern_budget`, `closure`.
    pub taints: BTreeMap<&'static str, u64>,
    pub reverts: Reverts,
    /// Attempts that resumed a failed target from the leftover its revert left (§3.7).
    pub resumes: u64,
    /// `recovery_unavailable` events.
    pub recovery_unavailable: u64,
    /// `activation_unstaged` events by reason: `headroom`, `revert_headroom`, `after_degraded`,
    /// `start_from_disk`, `kept_headroom`.
    pub unstaged: BTreeMap<String, u64>,
}

/// The reverts' counts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Reverts {
    /// Reverts that reached the state their attempt started from (`activation_reverted`).
    pub completed: u64,
    /// Tries of a revert that stopped (each leaves a leftover, or keeps it).
    pub failed: u64,
    /// Time spent `reverting`, ended reverts only, in milliseconds.
    pub reverting_ms: u64,
}

impl Counts {
    /// An attempt planned `plan`.
    pub fn planned(&mut self, plan: &ObjectPlan) {
        let mode = match &plan.outcome {
            Outcome::Wait { .. } => return,
            Outcome::Refused(_) => "refused",
            Outcome::Degraded(_) => "degraded",
            Outcome::Normal if plan.all_at_once || plan.batches.len() == 1 => "one_batch",
            Outcome::Normal if plan.has_staged_work() => "staged",
            Outcome::Normal => "several",
        };
        bump(self.by_mode.entry(mode).or_default());
        for taints in plan.tainted.profiles.values() {
            let mut seen = BTreeSet::new();
            for t in taints {
                let reason = taint_reason(t);
                if seen.insert(reason) {
                    bump(self.taints.entry(reason).or_default());
                }
            }
        }
    }

    /// An activation completed after `publications`.
    pub fn completed(&mut self, publications: usize) {
        let bucket = match publications {
            0 | 1 => "1",
            2 => "2",
            3..=4 => "3-4",
            5..=8 => "5-8",
            9..=16 => "9-16",
            _ => "17+",
        };
        bump(self.batches.entry(bucket).or_default());
    }

    /// An `activation_unstaged` event with `reason`.
    pub fn unstaged(&mut self, reason: &str) {
        // The reasons are the edge's own few; anything else is counted under one key.
        let known = [
            "headroom",
            "revert_headroom",
            "after_degraded",
            "start_from_disk",
            "kept_headroom",
        ];
        let key = if known.contains(&reason) { reason } else { "other" };
        bump(self.unstaged.entry(key.to_owned()).or_default());
    }

    /// An attempt resumed a failed target.
    pub fn resumed(&mut self) {
        bump(&mut self.resumes);
    }

    /// A revert reached the state its attempt started from.
    pub fn revert_completed(&mut self) {
        bump(&mut self.reverts.completed);
    }

    /// A revert stopped.
    pub fn revert_failed(&mut self) {
        bump(&mut self.reverts.failed);
    }

    /// `recovery_unavailable` went out.
    pub fn recovery_unavailable(&mut self) {
        bump(&mut self.recovery_unavailable);
    }

    /// The edge stopped `reverting` after `took`.
    pub fn reverted_for(&mut self, took: Duration) {
        let ms = u64::try_from(took.as_millis()).unwrap_or(u64::MAX);
        self.reverts.reverting_ms = self.reverts.reverting_ms.saturating_add(ms);
    }
}

fn bump(n: &mut u64) {
    *n = n.saturating_add(1);
}

/// A taint's reason as `status` names it.
fn taint_reason(t: &Taint) -> &'static str {
    match t {
        Taint::Global(_) => "global_field",
        Taint::Field(_) => "profile_field",
        Taint::Upstream(_) => "upstream",
        Taint::BundleClass(_) => "bundle_class",
        Taint::AnswerRule { .. } => "answer_rule",
        Taint::PatternBudget(_) => "pattern_budget",
        Taint::Closure(_) => "closure",
    }
}

#[cfg(test)]
mod tests {
    use super::super::plan::batch::Batch;
    use super::super::plan::object::{ObjectStep, Phase, Undo};
    use super::*;

    fn commit_step(builds: u64, frees: u64) -> ObjectStep {
        ObjectStep {
            phase: Phase::Staged,
            bundle: None,
            kind: None,
            builds,
            scratch: 0,
            margin: 0,
            frees,
            retains: 0,
            undo: Undo::default(),
            builds_parts: false,
            replaced: Vec::new(),
            built: Vec::new(),
            attaches: Vec::new(),
            drops: Vec::new(),
        }
    }

    fn batch(steps: std::ops::Range<usize>) -> Batch {
        Batch {
            steps,
            start: 0,
            peak: 0,
            revert_peak: None,
            end: 0,
            revert_headroom: None,
        }
    }

    /// A two-batch plan with one commit step and nothing tainted.
    fn base_plan(outcome: Outcome, all_at_once: bool) -> ObjectPlan {
        ObjectPlan {
            modes: BTreeMap::new(),
            tainted: Default::default(),
            steps: vec![commit_step(0, 4096)],
            batches: vec![batch(0..1), batch(1..2)],
            outcome,
            start: 0,
            budget: 0,
            reserve: 0,
            steady: 0,
            overlays: 0,
            overlay_budget: 0,
            detach: Vec::new(),
            bare: Vec::new(),
            unkept: Vec::new(),
            staged_sets: false,
            all_at_once,
            step_by_step: false,
        }
    }

    #[test]
    fn publications_fall_in_buckets_and_unknown_reasons_in_one() {
        let mut c = Counts::default();
        for n in [1, 2, 3, 4, 5, 9, 17, 40] {
            c.completed(n);
        }
        let got: Vec<(&str, u64)> = c.batches.iter().map(|(k, v)| (*k, *v)).collect();
        assert_eq!(
            got,
            [
                ("1", 1),
                ("17+", 2),
                ("2", 1),
                ("3-4", 2),
                ("5-8", 1),
                ("9-16", 1)
            ]
        );
        c.unstaged("headroom");
        c.unstaged("headroom");
        c.unstaged("made up");
        assert_eq!(c.unstaged["headroom"], 2);
        assert_eq!(c.unstaged["other"], 1);
        c.reverted_for(Duration::from_millis(1500));
        c.reverted_for(Duration::from_millis(500));
        assert_eq!(c.reverts.reverting_ms, 2000);
    }

    #[test]
    fn every_taint_and_unstaged_reason_counts_under_its_own_key() {
        // The keys `status.activations` documents (#153 §7), one per reason: a reason no scripted
        // run or gate reaches still lands under its own name, counted from the plan as an
        // attempt counts it.
        use super::super::plan::object::At;
        use super::super::plan::taint::Taint;
        let s = || "b".to_owned();
        let taints = [
            ("global_field", Taint::Global(s())),
            ("profile_field", Taint::Field(s())),
            ("upstream", Taint::Upstream(s())),
            ("bundle_class", Taint::BundleClass(s())),
            (
                "answer_rule",
                Taint::AnswerRule {
                    allow: s(),
                    answers: s(),
                },
            ),
            ("pattern_budget", Taint::PatternBudget(s())),
            ("closure", Taint::Closure(s())),
        ];
        let mut plan = base_plan(Outcome::Normal, false);
        for (key, t) in &taints {
            plan.tainted.profiles.insert(format!("p-{key}"), vec![t.clone()]);
        }
        let mut c = Counts::default();
        let mut waiting = plan.clone();
        waiting.outcome = Outcome::Wait {
            reason: "readers".into(),
            at: At::Config,
        };
        c.planned(&waiting);
        assert!(
            c.taints.is_empty(),
            "a plan waiting for readers counts nothing: {c:?}"
        );
        c.planned(&plan);
        for (key, _) in &taints {
            assert_eq!(c.taints.get(key), Some(&1), "{key}: {c:?}");
        }
        assert_eq!(c.taints.len(), taints.len(), "{c:?}");

        let reasons = [
            "headroom",
            "revert_headroom",
            "after_degraded",
            "start_from_disk",
            "kept_headroom",
        ];
        for r in reasons {
            c.unstaged(r);
        }
        for r in reasons {
            assert_eq!(c.unstaged.get(r), Some(&1), "{r}: {c:?}");
        }
        c.resumed();
        c.recovery_unavailable();
        c.revert_completed();
        c.revert_failed();

        // What `picket-edge status` prints (`activations`): the same keys on the wire.
        let v = serde_json::to_value(&c).unwrap();
        for (key, _) in &taints {
            assert_eq!(v["taints"][key], 1, "{key}: {v}");
        }
        for r in reasons {
            assert_eq!(v["unstaged"][r], 1, "{r}: {v}");
        }
        assert_eq!(v["by_mode"]["several"], 1, "{v}");
        assert_eq!(v["resumes"], 1, "{v}");
        assert_eq!(v["recovery_unavailable"], 1, "{v}");
        assert_eq!(v["reverts"]["completed"], 1, "{v}");
        assert_eq!(v["reverts"]["failed"], 1, "{v}");
    }

    #[test]
    fn taints_count_each_profile_once_per_reason() {
        use super::super::plan::taint::Taint;
        let mut plan = base_plan(Outcome::Normal, false);
        plan.tainted.profiles.insert(
            "work".into(),
            vec![
                Taint::Closure("feed1".into()),
                Taint::Closure("feed2".into()),
                Taint::Field("allow".into()),
                Taint::Field("block_response".into()),
            ],
        );
        plan.tainted.profiles.insert(
            "home".into(),
            vec![
                Taint::AnswerRule {
                    allow: "feed1".into(),
                    answers: "safe".into(),
                },
                Taint::Global("listeners".into()),
                Taint::Global("cache".into()),
            ],
        );
        plan.tainted
            .profiles
            .insert("kids".into(), vec![Taint::Closure("feed1".into())]);
        let mut c = Counts::default();
        c.planned(&plan);
        assert_eq!(c.taints.get("closure"), Some(&2), "{c:?}");
        assert_eq!(c.taints.get("profile_field"), Some(&1), "{c:?}");
        assert_eq!(c.taints.get("answer_rule"), Some(&1), "{c:?}");
        assert_eq!(c.taints.get("global_field"), Some(&1), "{c:?}");
        assert_eq!(c.taints.len(), 4, "{c:?}");
    }

    #[test]
    fn planned_distinguishes_several_from_staged() {
        use super::super::plan::object::{At, Degraded, DegradedReason, Mode, Refusal};
        use super::super::plan::taint::StageReason;

        let mut c = Counts::default();

        // Waiting plans are not counted.
        c.planned(&base_plan(
            Outcome::Wait {
                reason: "readers".into(),
                at: At::Config,
            },
            false,
        ));
        assert!(c.by_mode.is_empty());

        // Multi-batch activation whose Phase::Staged step only drops layers/dropped parts -> several.
        let mut several = base_plan(Outcome::Normal, false);
        several.modes.insert("b".into(), Mode::FastPath);
        c.planned(&several);

        // One-batch activation -> one_batch, even when a staged bundle is present.
        let mut one_batch = base_plan(Outcome::Normal, true);
        one_batch.batches = vec![batch(0..1)];
        one_batch
            .modes
            .insert("s".into(), Mode::Staged(vec![StageReason::NotLoaded]));
        c.planned(&one_batch);

        // Cautious single-batch plan (step_by_step with 1 commit step, all_at_once = false) -> one_batch.
        let mut cautious_single = base_plan(Outcome::Normal, false);
        cautious_single.step_by_step = true;
        cautious_single.batches = vec![batch(0..1)];
        c.planned(&cautious_single);

        // Cautious single-batch plan whose only step installs a verdict directory -> still one_batch.
        let mut cautious_single_verdict = base_plan(Outcome::Normal, false);
        cautious_single_verdict.step_by_step = true;
        cautious_single_verdict.batches = vec![batch(0..1)];
        cautious_single_verdict.staged_sets = true;
        c.planned(&cautious_single_verdict);

        // Multi-batch with a Mode::Staged bundle (even with 0 built bytes) -> staged.
        let mut staged_bundle = base_plan(Outcome::Normal, false);
        staged_bundle
            .modes
            .insert("s".into(), Mode::Staged(vec![StageReason::NotLoaded]));
        c.planned(&staged_bundle);

        // Multi-batch with a non-empty verdict directory built at phase 3 -> staged.
        let mut staged_verdict = base_plan(Outcome::Normal, false);
        staged_verdict.modes.insert("b".into(), Mode::FastPath);
        staged_verdict.staged_sets = true;
        staged_verdict.steps = vec![commit_step(1024, 512)];
        c.planned(&staged_verdict);

        // Multi-batch installing an empty (0-byte) verdict directory at phase 3 -> staged.
        let mut staged_empty_verdict = base_plan(Outcome::Normal, false);
        staged_empty_verdict.modes.insert("b".into(), Mode::FastPath);
        staged_empty_verdict.staged_sets = true;
        staged_empty_verdict.steps = vec![commit_step(0, 512)];
        c.planned(&staged_empty_verdict);

        // Degraded and refused plans keep their own modes.
        c.planned(&base_plan(
            Outcome::Degraded(Degraded {
                reason: DegradedReason::Headroom,
                split: Vec::new(),
                taint: BTreeMap::new(),
                dropped: Vec::new(),
                peak: 0,
                headroom: 0,
            }),
            false,
        ));
        c.planned(&base_plan(
            Outcome::Refused(Refusal {
                step: None,
                peak: 0,
                budget: 0,
                reason: "over".into(),
                at: At::Config,
            }),
            false,
        ));

        assert_eq!(c.by_mode.get("one_batch"), Some(&3));
        assert_eq!(c.by_mode.get("several"), Some(&1));
        assert_eq!(c.by_mode.get("staged"), Some(&3));
        assert_eq!(c.by_mode.get("degraded"), Some(&1));
        assert_eq!(c.by_mode.get("refused"), Some(&1));
    }
}
