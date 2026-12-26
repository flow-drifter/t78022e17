//! Picket's own client groups and device tags ([`ObjectRole`]): for every profile, on every edge's
//! controller, a `Picket:Default:<id>` and a `Picket:Allow:<id>` of both kinds, plus
//! `Picket:Default:none` (never `Picket:Allow:none`).
//!
//! - **The name is the mapping.** An object counts as a profile's exactly while it has the
//!   profile's name, as the edge's snapshot shows it ([`granted`]). Nothing about it is stored, so
//!   there is nothing to confirm on a new controller. Two of one name both count until merged.
//! - **Reconciled** ([`plan`], each edge check): a missing object is created, duplicates are merged
//!   into the one with the lowest id, and a deleted profile's are deleted. Each is a controller
//!   write like an operator's; one asked for is not asked again for [`WRITE_TTL_S`], so a failure
//!   is retried at that pace.
//! - **Deletion by id** (`unifi_deletions`): deleting a profile keeps the ids of its objects, in
//!   the same transaction, until a later read no longer holds them. Without that record they would
//!   only be objects with a Picket-like name.
//! - **Untracked** objects (a prefix of Picket's, any case, without exactly a profile's id) are
//!   never used, merged or deleted: they raise `unifi_profile_object`, as does a write of the plan
//!   that failed.

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use picket_api::unifi::{
    Capabilities, ControllerWrite, Group, GroupKind, NONE_PROFILE, ObjectRole, SiteInventory, WriteOp,
};

use super::{Inputs, WRITE_TTL_S, store};
use crate::alerts::{RaiseSpec, Severity};
use crate::config::Model;
use crate::error::CoreResult;
use crate::state::AppState;

/// Most writes of the plan waiting for an edge at once: the rest of
/// [`MAX_CONTROLLER_WRITES`](picket_api::unifi::MAX_CONTROLLER_WRITES) is an operator's.
const MAX_WAITING: usize = 16;
/// Most `unifi_profile_object` alerts raised per edge about untracked objects, and as many again about
/// failed changes: further problems of the same sort wait until one of them ends.
pub(super) const MAX_ALERTS: usize = 20;

/// The kind of alert this module raises.
pub const ALERT: &str = "unifi_profile_object";

/// A problem that calls for an alert.
pub struct Problem {
    /// A change by Picket that failed; else an untracked object.
    pub failed_change: bool,
    pub alert: RaiseSpec,
}

/// The site's objects of each kind.
pub fn lists(inv: &SiteInventory) -> [(GroupKind, &[Group]); 2] {
    [
        (GroupKind::ClientGroup, &inv.groups),
        (GroupKind::DeviceTag, &inv.tags),
    ]
}

/// The role and profile of `g` when it is named for a profile `model` has, or `Picket:Default:none`.
/// `Picket:Allow:none` is never owned.
pub fn owned<'a>(g: &'a Group, model: &Model) -> Option<(ObjectRole, &'a str)> {
    ObjectRole::of(&g.name).filter(|(role, p)| {
        (*role == ObjectRole::Profile && *p == NONE_PROFILE) || model.profiles.contains_key(*p)
    })
}

/// What a member's objects give it: the profiles of its Profile objects, and of its Allow ones.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Granted {
    pub profiles: BTreeSet<String>,
    pub allowed: BTreeSet<String>,
}

/// What `list`'s objects give each member, by MAC (offline members too).
pub fn granted(list: &[Group], model: &Model) -> BTreeMap<String, Granted> {
    let mut out: BTreeMap<String, Granted> = BTreeMap::new();
    for g in list {
        let Some((role, profile)) = owned(g, model) else {
            continue;
        };
        for mac in &g.members {
            let e = out.entry(mac.clone()).or_default();
            match role {
                ObjectRole::Profile => e.profiles.insert(profile.to_owned()),
                ObjectRole::Allow => e.allowed.insert(profile.to_owned()),
            };
        }
    }
    out
}

/// An object of a deleted profile, to delete (`unifi_deletions`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Deletion {
    pub edge: String,
    pub generation: String,
    pub kind: GroupKind,
    pub id: String,
    pub name: String,
    /// When its profile was deleted.
    pub at: String,
}

/// Every object of `name` in `list`, by id.
fn named<'a>(list: &'a [Group], name: &str) -> Vec<&'a Group> {
    let mut v: Vec<&Group> = list.iter().filter(|g| g.name == name).collect();
    v.sort_by(|a, b| a.id.cmp(&b.id));
    v
}

/// The writes that bring the site to one object per profile, role and kind, and none of a deleted
/// profile. Of several duplicates one is merged at a time.
pub fn plan(inv: &SiteInventory, caps: &Capabilities, model: &Model, deletions: &[Deletion]) -> Vec<WriteOp> {
    let (mut first, mut creates) = (Vec::new(), Vec::new());
    for (kind, list) in lists(inv) {
        let supported = match kind {
            GroupKind::ClientGroup => caps.groups,
            GroupKind::DeviceTag => caps.tags,
        };
        if !supported {
            continue;
        }
        for g in list {
            if owned(g, model).is_none()
                && deletions
                    .iter()
                    .any(|d| d.kind == kind && d.id == g.id && d.name == g.name)
            {
                first.push(WriteOp::DeleteGroup {
                    kind,
                    id: g.id.clone(),
                    name: g.name.clone(),
                });
            }
        }
        for profile in model.profiles.keys() {
            for role in ObjectRole::ALL {
                let name = role.object_name(profile);
                match named(list, &name).as_slice() {
                    [] => creates.push(WriteOp::CreateGroup { kind, name }),
                    [_] => {}
                    [keep, from, ..] => first.push(WriteOp::MergeGroups {
                        kind,
                        keep: keep.id.clone(),
                        from: from.id.clone(),
                        name,
                    }),
                }
            }
        }
        // Reconcile the reserved `Picket:Default:none` object (never `Picket:Allow:none`).
        let none_name = ObjectRole::Profile.object_name(NONE_PROFILE);
        match named(list, &none_name).as_slice() {
            [] => creates.push(WriteOp::CreateGroup {
                kind,
                name: none_name,
            }),
            [_] => {}
            [keep, from, ..] => first.push(WriteOp::MergeGroups {
                kind,
                keep: keep.id.clone(),
                from: from.id.clone(),
                name: none_name,
            }),
        }
    }
    first.append(&mut creates);
    first
}

/// Whether `name` starts with one of Picket's prefixes, in any case.
fn claims(name: &str) -> bool {
    ObjectRole::ALL.into_iter().any(|r| {
        name.get(..r.prefix().len())
            .is_some_and(|p| p.eq_ignore_ascii_case(r.prefix()))
    })
}

fn word(kind: GroupKind) -> &'static str {
    match kind {
        GroupKind::ClientGroup => "client group",
        GroupKind::DeviceTag => "device tag",
    }
}

/// The alerts of one edge: its untracked objects, and the writes of its plan that last failed. Every
/// one, also past [`MAX_ALERTS`]: an open alert must not end because others came before it.
fn problems(
    edge: &str,
    inv: &SiteInventory,
    model: &Model,
    deletions: &[Deletion],
    failed: &[(&WriteOp, &store::WriteRow)],
) -> Vec<Problem> {
    let edge_name = model.edges.get(edge).map_or(edge, |e| e.name.as_str());
    let problem = |failed_change: bool, key: String, title: String, details: serde_json::Value| Problem {
        failed_change,
        alert: RaiseSpec::new(
            ALERT,
            Severity::Warning,
            format!("{ALERT}:{edge}:{key}"),
            title,
            details,
        )
        .edge(edge),
    };
    let mut out = Vec::new();
    for (kind, list) in lists(inv) {
        for g in list {
            let going = deletions
                .iter()
                .any(|d| d.kind == kind && d.id == g.id && d.name == g.name);
            if !claims(&g.name) || owned(g, model).is_some() || going {
                continue;
            }
            out.push(problem(false,
                g.id.clone(),
                format!("Edge {edge_name}: UniFi {} {:?} matches no profile", word(kind), g.name),
                serde_json::json!({"edge": edge, "kind": kind, "id": g.id, "name": g.name, "reason": "untracked"}),
            ));
        }
    }
    for (op, w) in failed {
        let (what, kind, name) = match op {
            WriteOp::CreateGroup { kind, name } => ("create", kind, name),
            WriteOp::MergeGroups { kind, name, .. } => ("merge", kind, name),
            WriteOp::DeleteGroup { kind, name, .. } => ("delete", kind, name),
            _ => continue,
        };
        out.push(problem(
            true,
            format!("{what}:{}:{name}", word(*kind)),
            format!(
                "Edge {edge_name}: Picket couldn't {what} the UniFi {} {name:?}",
                word(*kind)
            ),
            serde_json::json!({"edge": edge, "kind": kind, "name": name, "reason": what, "error": w.error}),
        ));
    }
    out
}

/// One round for every edge with a snapshot: asks for the writes its plan lacks, and gives every
/// problem that calls for an alert.
pub async fn reconcile(state: &AppState, model: &Model, inputs: &Inputs) -> CoreResult<Vec<Problem>> {
    let now = inputs.now;
    let mut alerts = Vec::new();
    for (edge, snap) in &inputs.snapshots {
        let Some(c) = inputs
            .controller(edge)
            .filter(|_| model.edges.contains_key(edge))
            .cloned()
        else {
            continue;
        };
        let (e, generation) = (edge.clone(), c.generation.clone());
        let (reads, deletions, recent) = state
            .db
            .read(move |db| {
                Ok::<_, crate::error::CoreError>((
                    store::last_reads(db, &e)?,
                    store::deletions(db, &e, &generation)?,
                    store::recent_writes(db, &e, &generation, now)?,
                ))
            })
            .await?;
        let Some(caps) = reads.1.as_ref().map(|r| r.capabilities.clone()) else {
            continue;
        };
        let inv = &snap.inventory;
        let want = plan(inv, &caps, model, &deletions);
        // The newest non-expired request for the same change decides when to ask again, and the
        // newest the edge answered whether it failed. Explicitly expired writes (from a profile
        // delete/recreate) release their slot so a recreated profile does not wait out WRITE_TTL_S;
        // a late edge acknowledgement flips the row to accepted/verified and stops reissuing.
        let last = |op: &WriteOp| recent.iter().find(|w| &w.op == op && w.state != "expired");
        let answered = |op: &WriteOp| {
            recent
                .iter()
                .find(|w| &w.op == op && !["requested", "expired"].contains(&w.state.as_str()))
        };
        let failed: Vec<_> = want
            .iter()
            .filter_map(|op| answered(op).filter(|w| w.state == "failed").map(|w| (op, w)))
            .collect();
        alerts.extend(problems(edge, inv, model, &deletions, &failed));
        let usable = super::api::recent_read(&c, reads.1.as_ref(), now).is_ok()
            && !snap.ahead_of(now)
            && snap.expires_at(&c) > now.as_second();
        let ops: Vec<WriteOp> = want
            .iter()
            .filter(|op| last(op).is_none_or(|w| w.older_than(now, WRITE_TTL_S)))
            .cloned()
            .collect();
        if !usable || ops.is_empty() {
            continue;
        }
        let (e, generation, site) = (edge.clone(), c.generation.clone(), snap.site.clone());
        let asked = state
            .db
            .write(move |db| {
                let tx = db.transaction()?;
                if store::generation(&tx, &e)?.as_ref() != Some(&generation) {
                    return Ok(false);
                }
                let room = MAX_WAITING.saturating_sub(store::waiting_writes(&tx, &e, now)?);
                let now_s = crate::util::ts(&now);
                let n = ops.len().min(room);
                for op in ops.into_iter().take(room) {
                    let w = ControllerWrite {
                        id: super::api::new_write_id(),
                        generation: generation.clone(),
                        site: site.clone(),
                        op,
                    };
                    store::insert_write(&tx, &w, &e, &now_s)?;
                }
                tx.commit()?;
                Ok::<_, crate::error::CoreError>(n > 0)
            })
            .await?;
        if asked {
            state.edges.publisher.trigger(Some(edge));
        }
    }
    state.db.write(store::prune_deletions).await?;
    Ok(alerts)
}

impl store::WriteRow {
    fn older_than(&self, now: Timestamp, seconds: i64) -> bool {
        crate::util::parse_ts(&self.requested_at).is_none_or(|t| (now - t).as_secs() >= seconds)
    }
}
