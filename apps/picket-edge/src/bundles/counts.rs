//! What the edge's `status` counts of its activations since it started (#153 §7): attempts by how
//! their plan runs, batches per activation, taints by reason, reverts, resumes,
//! `recovery_unavailable` and `activation_unstaged` by reason. Per boot, in memory only.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::Serialize;

use super::plan::object::{ObjectPlan, Outcome, Phase};
use super::plan::taint::Taint;

/// The activations' counts (`status.activations`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Counts {
    /// Attempts by how their plan runs: `one_batch` (everything at once), `several` (batches
    /// before the config swap), `staged` (batches, and a staged group built for the swap),
    /// `degraded` (§3.9) or `refused`. An attempt whose plan waits isn't counted.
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
    /// `start_from_disk`.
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
            Outcome::Normal if plan.all_at_once => "one_batch",
            Outcome::Normal if plan.steps.iter().any(|s| s.phase == Phase::Staged) => "staged",
            Outcome::Normal => "several",
        };
        bump(self.by_mode.entry(mode).or_default());
        for taints in plan.tainted.profiles.values() {
            for t in taints {
                bump(self.taints.entry(taint_reason(t)).or_default());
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
        let known = ["headroom", "revert_headroom", "after_degraded", "start_from_disk"];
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
    use super::*;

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
}
