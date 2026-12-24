//! The names of an attempt's steps, which its undo journal keeps and which are compared as it runs,
//! and what each step does by the plan (the bundles it stages, its unions and layers).
//!
//! With the testkit, also the record of what the preflight approved and what the attempt did
//! (`Executed`), so tests see live activation execute exactly the approved steps. Every
//! departure from the approved plan is recorded with why (a re-plan after a held reader, a layer
//! phase 1 couldn't attach), never silent.

#[cfg(feature = "testkit")]
use std::collections::BTreeMap;

use picket_api::ids::short_id;

use super::plan::object::{Attachment, Mode, ObjectPlan, ObjectStep, Phase};
use super::plan::{Layer, StepKind};
#[cfg(feature = "testkit")]
use super::plan::{batch::Batch, object::Outcome};

/// An attempt's record.
#[cfg(feature = "testkit")]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Executed {
    /// The object the attempt activates.
    pub object: String,
    /// How the attempt ran: `at once`, `normal` or `degraded: …`; `wait: …` or `refused: …` for
    /// one its plan didn't admit (nothing ran).
    pub outcome: String,
    /// Each bundle's mode in the plan ([`Mode`]).
    pub modes: BTreeMap<String, String>,
    /// The staged group's bundles a degraded plan splits part by part (#153 §3.9).
    pub split: Vec<String>,
    /// The batches the preflight approved, as the names of their steps.
    pub approved: Vec<Vec<String>>,
    /// The batches the attempt was to run: the approved ones, those after a re-plan replaced.
    pub planned: Vec<Vec<String>>,
    /// Each publication the attempt made, as the names of the steps it published.
    pub ran: Vec<Vec<String>>,
    /// Where the attempt departed from the approved plan, each with why.
    pub divergences: Vec<String>,
}

#[cfg(feature = "testkit")]
impl Executed {
    /// The record of an attempt that runs `plan`.
    pub fn of(object: &str, plan: &ObjectPlan) -> Self {
        let approved = names(plan, &plan.batches);
        Executed {
            object: object.to_owned(),
            outcome: outcome(plan),
            modes: plan
                .modes
                .iter()
                .map(|(b, m)| (b.clone(), format!("{m:?}")))
                .collect(),
            split: match &plan.outcome {
                Outcome::Degraded(d) => d.split.clone(),
                _ => Vec::new(),
            },
            planned: approved.clone(),
            approved,
            ran: Vec::new(),
            divergences: Vec::new(),
        }
    }
}

/// How `plan` runs.
#[cfg(feature = "testkit")]
pub fn outcome(plan: &ObjectPlan) -> String {
    match &plan.outcome {
        Outcome::Normal if plan.all_at_once => "at once".into(),
        Outcome::Normal => "normal".into(),
        Outcome::Degraded(d) => format!("degraded: {:?}, split {:?}", d.reason, d.split),
        Outcome::Wait { reason, .. } => format!("wait: {reason}"),
        Outcome::Refused(r) => format!("refused: {}", r.reason),
    }
}

/// The names of `batches`' steps.
#[cfg(feature = "testkit")]
pub fn names(plan: &ObjectPlan, batches: &[Batch]) -> Vec<Vec<String>> {
    batches
        .iter()
        .map(|b| {
            plan.steps
                .get(b.steps.clone())
                .unwrap_or_default()
                .iter()
                .map(|st| step_name(plan, st))
                .collect()
        })
        .collect()
}

/// A bundle step's kind as the record names it.
pub fn kind_label(k: &StepKind) -> String {
    match k {
        StepKind::Whole => "whole".into(),
        StepKind::ColdSettle => "cold settle".into(),
        k => k.part(),
    }
}

/// A phase as the record names it.
pub fn phase_label(p: Phase) -> &'static str {
    match p {
        Phase::Begin => "begin",
        Phase::Transitional => "transitional",
        Phase::Tier1 => "tier1",
        Phase::Tier2 => "tier2",
        Phase::Add => "add",
        Phase::Staged => "staged",
    }
}

/// The bundles phase 1 puts in union mode.
pub fn unions(st: &ObjectStep) -> Vec<String> {
    st.attaches
        .iter()
        .filter_map(|a| match a {
            Attachment::Union(b) => Some(b.to_string()),
            _ => None,
        })
        .collect()
}

/// The bundles whose layer phase 1 attaches.
pub fn layers(st: &ObjectStep) -> Vec<String> {
    st.attaches
        .iter()
        .filter_map(|a| match a {
            Attachment::Layer { bundle, .. } => Some(bundle.to_string()),
            _ => None,
        })
        .collect()
}

/// Phase 1's name: `begin`, then the bundles it puts in union mode (` unions=…`) and those whose
/// layer it attaches (` layers=…`), each only when there are any.
pub fn begin_name(unions: &[String], layers: &[String]) -> String {
    let mut s = phase_label(Phase::Begin).to_owned();
    for (what, bundles) in [("unions", unions), ("layers", layers)] {
        if !bundles.is_empty() {
            s.push(' ');
            s.push_str(what);
            s.push('=');
            s.push_str(&bundles.join(","));
        }
    }
    s
}

/// The bundles the staged step builds.
pub fn staged(plan: &ObjectPlan) -> Vec<String> {
    plan.modes
        .iter()
        .filter(|(_, m)| matches!(m, Mode::Staged(_)))
        .map(|(b, _)| b.clone())
        .collect()
}

/// The staged step's name: `staged`, the bundles it builds, and the running verdict sets
/// detached before it so it fits (` detach=…`, a degraded transition, #153 §3.9), each only when
/// there are any.
pub fn staged_name(bundles: &[String], detached: &[String]) -> String {
    let mut s = phase_label(Phase::Staged).to_owned();
    if !bundles.is_empty() {
        s.push(' ');
        s.push_str(&bundles.join(","));
    }
    if !detached.is_empty() {
        s.push_str(" detach=");
        s.push_str(&detached.join(","));
    }
    s
}

/// The running verdict sets `plan` detaches before its staged step.
pub fn detached(plan: &ObjectPlan) -> Vec<String> {
    plan.detach.iter().map(|(p, _, _)| p.clone()).collect()
}

/// What a head step does of the layer as the record names it: the heads whose files it
/// attaches (when phase 1 didn't), a layer kept, or none.
pub fn layer_label(layer: &Layer) -> Option<String> {
    match layer {
        Layer::Attach(heads) => Some(format!(
            "layer={}",
            heads
                .iter()
                .map(|(h, _)| short_id(h))
                .collect::<Vec<_>>()
                .join(",")
        )),
        Layer::Kept => Some("layer=kept".into()),
        Layer::Refused(..) => Some("no layer".into()),
        Layer::None => None,
    }
}

/// The layer `plan` gives a bundle: the files phase 1 attaches ([`Layer::Attach`]), a layer
/// attached before the attempt that it keeps, why it may have none (degraded), or none.
pub fn planned_layer(plan: &ObjectPlan, bundle: &str) -> Layer {
    if plan.all_at_once {
        return Layer::None;
    }
    match plan.modes.get(bundle) {
        Some(Mode::Layer(l)) => l.clone(),
        Some(Mode::Unprotected(k, why)) => Layer::Refused(*k, why.clone()),
        _ => Layer::None,
    }
}

/// The layer a bundle's head step runs with in `plan`: the one phase 1 attached, kept
/// ([`Layer::Kept`]).
pub fn head_layer(plan: &ObjectPlan, bundle: &str) -> Layer {
    match planned_layer(plan, bundle) {
        Layer::Attach(_) => Layer::Kept,
        l => l,
    }
}

/// A step's name: its phase, and its bundle, part and layer, phase 1's unions and layers, or the
/// bundles the staged step builds and the sets it detaches first. Phase 1 attaches the layers,
/// so the head step of a bundle it gave one keeps it (`layer=kept`).
pub fn step_name(plan: &ObjectPlan, st: &ObjectStep) -> String {
    let phase = phase_label(st.phase);
    match st.phase {
        Phase::Begin => begin_name(&unions(st), &layers(st)),
        Phase::Transitional => phase.into(),
        Phase::Staged => staged_name(&staged(plan), &detached(plan)),
        Phase::Tier1 | Phase::Tier2 | Phase::Add => {
            let bundle = st.bundle.as_deref().unwrap_or_default();
            let kind = st.kind.as_ref().map(kind_label).unwrap_or_default();
            bundle_step_name(st.phase, bundle, &kind, layer_of(plan, bundle, st.kind.as_ref()))
        }
    }
}

fn layer_of(plan: &ObjectPlan, bundle: &str, kind: Option<&StepKind>) -> Option<String> {
    if kind != Some(&StepKind::Head) {
        return None;
    }
    layer_label(&head_layer(plan, bundle))
}

/// A bundle step's name.
pub fn bundle_step_name(phase: Phase, bundle: &str, kind: &str, layer: Option<String>) -> String {
    let mut s = format!("{} {bundle} {kind}", phase_label(phase));
    if let Some(l) = layer {
        s.push(' ');
        s.push_str(&l);
    }
    s
}
