//! An attempt's `activation_unstaged` events (#153 §3.5, §3.7, §3.9): the operational event for
//! an attempt going ahead without the protection of the normal path, once per attempt and reason.
//! `run_plan` sends `headroom` (a degraded transition splitting the staged group) and
//! `after_degraded` (an attempt from a leftover) as the attempt starts, and `revert_headroom`
//! with the first batch taking a step whose undo doesn't fit. `kept_headroom` says which bundles don't
//! keep the version they ran. A verdict set detached before the
//! staged step has its own `headroom` event, one per set (`detach_set`). A start from disk that
//! serves other than the newest stored config's heads sends `start_from_disk` as it goes live.

use std::collections::BTreeMap;

use picket_api::ids::short_id;
use picket_api::reason::Reason;
use serde_json::{Map, Value};

use super::plan::batch::{Batch, RevertHeadroom};
use super::plan::object::{DegradedReason, ObjectPlan, Outcome};
use crate::logs::fields;

/// The `headroom` event of a degraded bundle plan: the bundles split, their parts and why
/// each staged, the staged step's peak in the normal plan and the headroom it had, and the
/// protections dropped (a verdict set detached beside the split among them). `None` when `plan`
/// isn't degraded for headroom, or when its verdict-set detach alone made the staged step fit:
/// `detach_set` reports each set then.
pub fn headroom(target: &str, plan: &ObjectPlan) -> Option<Map<String, Value>> {
    let Outcome::Degraded(d) = &plan.outcome else {
        return None;
    };
    if d.reason != DegradedReason::Headroom || (d.split.is_empty() && !plan.detach.is_empty()) {
        return None;
    }
    let parts: Map<String, Value> = d
        .split
        .iter()
        .map(|b| {
            let parts: Vec<String> = plan
                .steps
                .iter()
                .filter(|st| st.bundle.as_deref() == Some(b.as_str()))
                .filter_map(|st| st.kind.as_ref().map(|k| k.part()))
                .collect();
            (b.clone(), parts.into())
        })
        .collect();
    let taint: Map<String, Value> = d
        .taint
        .iter()
        .map(|(b, why)| {
            let why: Vec<String> = why.iter().map(|r| r.label()).collect();
            (b.clone(), why.into())
        })
        .collect();
    let mut f = fields(&[("target", target.into()), ("reason", "headroom".into())]);
    f.insert("bundles".into(), d.split.clone().into());
    f.insert("parts".into(), parts.into());
    f.insert("taint".into(), taint.into());
    f.insert("peak_bytes".into(), d.peak.into());
    f.insert("headroom_bytes".into(), d.headroom.into());
    f.insert("dropped".into(), d.dropped.clone().into());
    Some(f)
}

/// The `after_degraded` event (§3.7): the attempt runs from the leftover the failed revert of
/// `leftover_of` left (`None` when no revert is pending any more, or the leftover is a start
/// from disk's).
pub fn after_degraded(target: &str, leftover_of: Option<&str>) -> Map<String, Value> {
    fields(&[
        ("target", target.into()),
        ("reason", "after_degraded".into()),
        ("leftover_of", leftover_of.map_or(Value::Null, Value::from)),
    ])
}

/// A bundle a start from disk serves other than its stored config says (§3.7 Restart).
#[derive(Clone, Debug)]
pub struct Fallback {
    /// The stored config's head, which loads from neither the store nor core.
    pub head: String,
    /// What serves instead: the record's head, or nothing (the bundle is left out).
    pub serves: Option<String>,
    /// Why the head (and the record's, when it failed too) can't load.
    pub reason: Reason,
}

impl Fallback {
    /// The executed record's note of it (`super::executed::Executed::divergences`).
    pub fn divergence(&self, bundle: &str) -> String {
        let serves = self.serves.as_deref().map_or_else(
            || "left out".to_owned(),
            |a| format!("serves the record's head {}", short_id(a)),
        );
        format!(
            "start from disk: bundle {bundle}: head {} loads from neither the store nor core \
             ({}); {serves}",
            short_id(&self.head),
            self.reason
        )
    }
}

/// The `start_from_disk` event (§3.7 Restart): a start from disk serves other heads than its
/// config's for `fallen`, the bundles
/// whose stored head loads from neither the store nor core, each with that head, what serves
/// instead (the record's head, null when left out) and why. The caller adds the window's fields
/// (`attempt_id`, `previous_object`, `leftover_objects`, `seq_start`).
pub fn start_from_disk(target: &str, fallen: &BTreeMap<String, Fallback>) -> Map<String, Value> {
    let bundles: Map<String, Value> = fallen
        .iter()
        .map(|(b, f)| {
            let mut v = Map::new();
            v.insert("head".into(), short_id(&f.head).into());
            v.insert(
                "serves".into(),
                f.serves.as_deref().map_or(Value::Null, |a| short_id(a).into()),
            );
            v.insert("reason".into(), f.reason.clone().into());
            (b.clone(), v.into())
        })
        .collect();
    let mut f = fields(&[("target", target.into()), ("reason", "start_from_disk".into())]);
    f.insert("bundles".into(), bundles.into());
    f
}

/// The `kept_headroom` event: `bundles` change over without the version they ran beside them, as it
/// doesn't fit. A name that both versions block can be answered between two publications.
pub fn kept_headroom(target: Option<&str>, bundles: &[String]) -> Map<String, Value> {
    let mut f = fields(&[
        ("target", target.map_or(Value::Null, Value::from)),
        ("reason", "kept_headroom".into()),
    ]);
    f.insert("bundles".into(), bundles.into());
    f
}

/// The `revert_headroom` event (§3.5): `first`'s step is taken although undoing it doesn't fit;
/// `steps` names every such step of `batches`, `first`'s among them. The revert peak is null when
/// it can't be costed (a replaced part's head isn't known).
pub fn revert_headroom(target: &str, first: &RevertHeadroom, batches: &[Batch]) -> Map<String, Value> {
    let steps: Vec<String> = batches
        .iter()
        .filter_map(|b| b.revert_headroom.as_ref())
        .map(|r| r.step.clone())
        .collect();
    let mut f = fields(&[
        ("target", target.into()),
        ("reason", "revert_headroom".into()),
        ("step", first.step.clone().into()),
    ]);
    f.insert("peak_bytes".into(), first.forward.into());
    f.insert(
        "revert_peak_bytes".into(),
        if first.revert == u64::MAX {
            Value::Null
        } else {
            first.revert.into()
        },
    );
    f.insert("headroom_bytes".into(), first.headroom.into());
    f.insert("steps".into(), steps.into());
    f
}
