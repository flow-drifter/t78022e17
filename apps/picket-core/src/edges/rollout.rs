//! Rollout: what core publishes for an edge against what the edge reports it runs (#119; UI
//! need A-3).
//!
//! Core names a config, bundle heads, verdict-set heads and a secrets envelope in each edge's
//! manifest (`edge_named`, with when it first named each). The edge reports what it runs
//! (`versions`, `have`) and how far it is with the newest object (`have.activation`), and the
//! envelope whose values it uses (`have.secrets`: a rotated secret is applied only once the edge
//! reports the envelope holding it, #169). [`derive()`] puts the two side by side, one item per
//! named version:
//!
//! - `applied`: the edge runs it, all of it.
//! - `pending`: the edge is online and doesn't run it yet, or runs it with a part not loaded
//!   (a bundle's cold part, a verdict set: no usable SSD). The reason says which.
//! - `failed`: the edge refused it and won't try again until core names another.
//! - `unconfirmed`: core hasn't heard from the edge since it named this version. It says what
//!   it last knew, never that the edge is behind.
//!
//! Everything here is read from live state and `edge_named`: nothing is stored for it, and
//! nothing the edge sends is trusted beyond what [`crate::edges::messages`] bounds.

use jiff::Timestamp;
use schemars::JsonSchema;
use serde::Serialize;

use picket_api::logs::BundleVersion;
use picket_api::reason::Reason as Said;
use picket_api::session::{ActivationFailure, ActivationState, ActivationStatus};

use crate::alerts::names;
use crate::edges::hub::EdgeLive;
use crate::error::{CoreError, CoreResult};
use crate::state::SharedState;

/// A row of `edge_named`.
#[derive(Clone, Debug, Default)]
pub struct Named {
    /// `config`, `bundle`, `verdict_set` or `secrets`.
    pub kind: String,
    /// `''` for the config and the envelope, else the bundle or the verdict set's provider.
    pub target: String,
    pub id: String,
    pub named_at: String,
    /// The first heartbeat that showed it active: when it was applied, never whether it runs
    /// now.
    pub active_at: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ItemState {
    Applied,
    Unconfirmed,
    Pending,
    Failed,
}

/// Why an item isn't `applied`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// Core hasn't heard from the edge since it named this version.
    Offline,
    /// The edge is working on the object that names it and nothing has failed.
    Activating,
    /// The edge can't fetch, verify or store one of its files yet and tries again.
    WaitingForDownload,
    /// It doesn't fit the edge's memory budget.
    OverBudget,
    /// A step failed for another reason and the edge tries again.
    Retrying,
    /// The edge refused it: it can't run until core names another.
    Rejected,
    /// Another part of the same object failed, and this one waits for it.
    BehindFailure,
    /// The edge runs it, but its part on the SSD isn't loaded: there is no usable SSD.
    StorageUnavailable,
    /// The edge runs it, but its part on the SSD isn't loaded yet (`detail` has the last
    /// failure, if any).
    NotLoaded,
    /// The edge is online, doesn't run it and doesn't say why (a release that doesn't report
    /// its activation).
    Unknown,
    /// An attempt failed after the edge had applied part of the object, and the edge is going
    /// back to what it ran before (`reverting`, #153 §3.7), filtering meanwhile; then it tries
    /// again (`detail`: the failure, on the part that failed).
    Reverting,
}

/// One version core names for an edge, against what the edge runs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct RolloutItem {
    /// `config`, `bundle`, `verdict_set` or `secrets`.
    pub kind: String,
    /// Empty for the config and the envelope, else the bundle or the verdict set's provider.
    pub target: String,
    /// The version core names now.
    pub published: String,
    /// When core first named it for this edge.
    pub published_at: String,
    /// The version the edge last reported running for this target, as it reports it (short
    /// ids for the config and bundles); `None` when it reports none.
    pub applied: Option<String>,
    /// When core first saw `published` running on the edge.
    pub applied_at: Option<String>,
    /// The edge runs parts of more than one head of this bundle (an activation is under way or
    /// stopped part-way).
    pub mixed: bool,
    pub state: ItemState,
    /// Since when it has been waiting (`published_at`), unless `applied`.
    pub pending_since: Option<String>,
    pub reason: Option<Reason>,
    /// The edge's own words for a failure.
    pub detail: Option<String>,
}

/// An edge's rollout: every version core names for it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Rollout {
    /// The worst of the items: `failed`, then `pending`, `unconfirmed`, `applied` (also when
    /// core names nothing).
    pub state: ItemState,
    /// The config; `None` while core names none for the edge.
    pub config: Option<RolloutItem>,
    /// By bundle (`target`).
    pub bundles: Vec<RolloutItem>,
    /// By provider (`target`).
    pub verdict_sets: Vec<RolloutItem>,
    /// The secrets envelope; `None` while core names none for the edge (its config needs no
    /// secret, or the edge hasn't reported its key).
    pub secrets: Option<RolloutItem>,
}

impl Rollout {
    /// Every item: the config, then bundles, verdict sets and the envelope.
    pub fn items(&self) -> impl Iterator<Item = &RolloutItem> {
        self.config
            .iter()
            .chain(&self.bundles)
            .chain(&self.verdict_sets)
            .chain(&self.secrets)
    }
}

/// One edge in the fleet view (`GET /rollout`).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct EdgeRollout {
    pub edge: String,
    pub name: String,
    /// Core heard from the edge within the offline threshold.
    pub online: bool,
    pub last_seen: Option<String>,
    /// The edge's own account of its newest object, as last reported.
    pub activation: Option<ActivationStatus>,
    #[serde(flatten)]
    pub rollout: Rollout,
}

/// The fleet view.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct FleetRollout {
    /// By edge name.
    pub edges: Vec<EdgeRollout>,
}

/// The activation status as shown: times an edge's clock put in the future are brought back to
/// `now`, so an age computed from them is never negative.
pub fn shown(a: &ActivationStatus, now: Timestamp) -> ActivationStatus {
    let mut a = a.clone();
    a.since = a.since.min(now);
    if let Some(f) = &mut a.failure {
        f.since = f.since.min(now);
        f.at = f.at.min(now);
    }
    a
}

fn failure_is_for(f: &ActivationFailure, n: &Named) -> bool {
    match n.kind.as_str() {
        "config" => matches!(f.component.as_str(), "config" | "firewall"),
        kind => {
            f.component == kind
                && f.id.as_deref() == Some(n.target.as_str())
                && f.head.as_deref().is_none_or(|h| h == n.id)
        }
    }
}

fn failure_reason(f: &ActivationFailure, blocked: bool) -> Reason {
    match f.stage.as_str() {
        "budget" => Reason::OverBudget,
        _ if blocked => Reason::Rejected,
        "fetch" | "verify" | "store" => Reason::WaitingForDownload,
        _ => Reason::Retrying,
    }
}

/// What the failure that `live` reports is about, for the items waiting behind it ([`derive()`]).
pub fn failed_part(live: &EdgeLive) -> Option<Said> {
    let f = live.have.activation.as_ref()?.failure.as_ref()?;
    Some(failure_name(f))
}

fn failure_name(f: &ActivationFailure) -> Said {
    match (&f.id, f.component.as_str()) {
        (Some(id), "bundle") => Said::from("bundle ").bundle(id),
        (Some(id), "verdict_set") => Said::from("the verdicts of lookup provider ").lookup_provider(id),
        (_, "firewall") => "the firewall".into(),
        (_, "assignment") => "the UniFi assignment".into(),
        _ => "the config".into(),
    }
}

/// What `live` reports for `n`: the version, whether it is the one core names, and whether it is a mix.
fn reported(n: &Named, live: &EdgeLive) -> (Option<String>, bool, bool) {
    let versions = live.versions.as_ref();
    let short = picket_api::ids::short_id(&n.id);
    match n.kind.as_str() {
        "config" => {
            let v = versions.map(|v| v.config.clone()).filter(|c| !c.is_empty());
            // What the edge reports now, never that it ran this config once.
            let runs = v.as_deref().is_some_and(|c| c == short || c == n.id);
            (v, runs, false)
        }
        // The envelope whose values the edge uses (`have.secrets`, active first).
        "secrets" => {
            let v = live.have.secrets.first().cloned();
            let runs = v.as_deref() == Some(n.id.as_str());
            (v, runs, false)
        }
        "bundle" => match versions.and_then(|v| v.bundles.get(&n.target)) {
            Some(BundleVersion::Plain(h)) => (Some(h.clone()), h == short || *h == n.id, false),
            Some(BundleVersion::Parts(_)) => (None, false, true),
            None => (None, false, false),
        },
        _ => {
            let v = live
                .have
                .verdict_sets
                .get(&n.target)
                .and_then(|l| l.first())
                .cloned();
            let runs = v.as_deref() == Some(n.id.as_str());
            (v, runs, false)
        }
    }
}

/// Why the envelope `n` isn't in use.
fn secrets_waiting(n: &Named, live: &EdgeLive) -> (ItemState, Option<Reason>, Option<String>) {
    // Secrets are applied apart from the object (#154): only the edge's own word
    // about them counts, never another part's failure.
    let unusable = live
        .conditions
        .iter()
        .find(|c| c.kind == picket_api::session::condition_kind::SECRETS_UNAVAILABLE);
    match unusable {
        Some(c) => (
            ItemState::Pending,
            Some(Reason::Retrying),
            c.detail
                .as_ref()
                .and_then(|d| d["reason"].as_str())
                .map(str::to_owned),
        ),
        None if live.have.in_progress.secrets.as_deref() == Some(n.id.as_str()) => {
            (ItemState::Pending, Some(Reason::Activating), None)
        }
        None => (ItemState::Pending, Some(Reason::Unknown), None),
    }
}

/// The rollout of an edge whose `edge_named` rows are `named` and live state `live`. `online`:
/// core heard from it within the offline threshold on this run
/// ([`crate::edges::interfaces::current`]). `failed`: [`failed_part`] with the names in it.
pub fn derive(named: &[Named], live: &EdgeLive, online: bool, failed: Option<&str>) -> Rollout {
    let versions = live.versions.as_ref();
    let act = live.have.activation.as_ref();
    // The edge says the newest object it knows runs (or says nothing about it).
    let object_runs = act.is_none_or(|a| a.state == ActivationState::Applied);
    let failure = act.and_then(|a| {
        a.failure
            .as_ref()
            .filter(|_| matches!(a.state, ActivationState::Retrying | ActivationState::Blocked))
            .map(|f| (f, a.state == ActivationState::Blocked))
    });
    let mut items: Vec<RolloutItem> = named
        .iter()
        .filter(|n| matches!(n.kind.as_str(), "config" | "bundle" | "verdict_set" | "secrets"))
        .map(|n| {
            let (applied, runs, mixed) = reported(n, live);
            // A part the running object names that isn't loaded: a bundle's cold part, a set.
            let not_loaded = versions.is_some_and(|v| match n.kind.as_str() {
                "bundle" => v.not_loaded.cold.contains(&n.target),
                "verdict_set" => v.not_loaded.verdict_sets.contains(&n.target),
                _ => false,
            });
            let why_not_loaded = act.and_then(|a| {
                a.not_loaded
                    .iter()
                    .find(|p| p.component == n.kind && p.id == n.target)
                    .map(|p| p.reason.to_string())
            });
            let (state, reason, detail) = if runs && !not_loaded {
                (ItemState::Applied, None, None)
            } else if not_loaded && (runs || object_runs) {
                match why_not_loaded.as_deref() {
                    Some("storage_unavailable") => {
                        (ItemState::Pending, Some(Reason::StorageUnavailable), None)
                    }
                    Some("pending") | None => (ItemState::Pending, Some(Reason::NotLoaded), None),
                    Some(other) => (
                        ItemState::Pending,
                        Some(Reason::NotLoaded),
                        Some(other.to_owned()),
                    ),
                }
            } else if !online {
                (ItemState::Unconfirmed, Some(Reason::Offline), None)
            } else if n.kind == "secrets" {
                secrets_waiting(n, live)
            } else {
                match (act, failure) {
                    (None, _) => (ItemState::Pending, Some(Reason::Unknown), None),
                    (Some(a), _) if a.state == ActivationState::Reverting => (
                        ItemState::Pending,
                        Some(Reason::Reverting),
                        a.failure
                            .as_ref()
                            .filter(|f| failure_is_for(f, n))
                            .map(|f| f.reason.to_string()),
                    ),
                    (Some(_), Some((f, blocked))) if failure_is_for(f, n) => (
                        if blocked {
                            ItemState::Failed
                        } else {
                            ItemState::Pending
                        },
                        Some(failure_reason(f, blocked)),
                        Some(f.reason.to_string()),
                    ),
                    (Some(_), Some((f, _))) => (
                        ItemState::Pending,
                        Some(Reason::BehindFailure),
                        Some(format!("{}: {}", failed.unwrap_or("another part"), f.reason)),
                    ),
                    // The edge says its object runs, yet not this version: its object isn't
                    // core's newest (it hasn't fetched it yet).
                    (Some(a), None) if a.state == ActivationState::Applied => {
                        (ItemState::Pending, Some(Reason::Unknown), None)
                    }
                    (Some(_), None) => (ItemState::Pending, Some(Reason::Activating), None),
                }
            };
            RolloutItem {
                kind: n.kind.clone(),
                target: n.target.clone(),
                published: n.id.clone(),
                published_at: n.named_at.clone(),
                applied,
                applied_at: n.active_at.clone(),
                mixed,
                pending_since: (state != ItemState::Applied).then(|| n.named_at.clone()),
                state,
                reason,
                detail,
            }
        })
        .collect();
    items.sort_by(|a, b| a.target.cmp(&b.target));
    let state = items.iter().map(|i| i.state).max().unwrap_or(ItemState::Applied);
    let mut out = Rollout {
        state,
        config: None,
        bundles: Vec::new(),
        verdict_sets: Vec::new(),
        secrets: None,
    };
    for i in items {
        match i.kind.as_str() {
            "config" => out.config = Some(i),
            "bundle" => out.bundles.push(i),
            "secrets" => out.secrets = Some(i),
            _ => out.verdict_sets.push(i),
        }
    }
    out
}

/// The fleet view: every edge's rollout, from live state and one read of `edge_named`.
pub async fn fleet(state: &SharedState) -> CoreResult<FleetRollout> {
    let model = state.config.model().await?;
    let lives: Vec<(String, EdgeLive)> = model
        .edges
        .keys()
        .map(|id| (id.clone(), state.edges.hub.live(id)))
        .collect();
    let (rows, mut lives) = state
        .db
        .read(|c| {
            let lives: std::collections::BTreeMap<_, _> = lives
                .into_iter()
                .map(|(id, live)| {
                    let failed = failed_part(&live).map(|f| names::reason(Some(c), &f));
                    (id, (live, failed))
                })
                .collect();
            let mut st = c.prepare(
                "SELECT edge_id, kind, target, id, named_at, active_at FROM edge_named ORDER BY edge_id",
            )?;
            let rows = st
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        Named {
                            kind: r.get(1)?,
                            target: r.get(2)?,
                            id: r.get(3)?,
                            named_at: r.get(4)?,
                            active_at: r.get(5)?,
                        },
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, CoreError>((rows, lives))
        })
        .await?;
    let mut by_edge: std::collections::BTreeMap<String, Vec<Named>> = Default::default();
    for (edge, n) in rows {
        by_edge.entry(edge).or_default().push(n);
    }
    let now = state.clock.now();
    let mut edges: Vec<EdgeRollout> = model
        .edges
        .iter()
        .map(|(id, def)| {
            let (live, failed) = lives.remove(id).unwrap_or_default();
            let online = crate::edges::interfaces::current(&live);
            EdgeRollout {
                edge: id.clone(),
                name: def.name.clone(),
                online,
                last_seen: live.last_seen.map(|t| crate::util::ts(&t)),
                activation: live.have.activation.as_ref().map(|a| shown(a, now)),
                rollout: derive(
                    by_edge.get(id).map_or(&[][..], Vec::as_slice),
                    &live,
                    online,
                    failed.as_deref(),
                ),
            }
        })
        .collect();
    edges.sort_by(|a, b| (&a.name, &a.edge).cmp(&(&b.name, &b.edge)));
    Ok(FleetRollout { edges })
}

#[cfg(test)]
mod tests {
    use super::*;
    use picket_api::logs::{BundleParts, Versions};
    use picket_api::session::NotLoadedPart;

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    /// With IDs, as for resources without a name.
    fn derive(rows: &[Named], live: &EdgeLive, online: bool) -> Rollout {
        let failed = failed_part(live).map(|f| f.to_string());
        super::derive(rows, live, online, failed.as_deref())
    }

    fn named(kind: &str, target: &str, id: &str, active: bool) -> Named {
        Named {
            kind: kind.into(),
            target: target.into(),
            id: id.into(),
            named_at: "2026-01-01T00:00:00.000000Z".into(),
            active_at: active.then(|| "2026-01-01T00:00:05.000000Z".into()),
        }
    }

    /// The config item says what the edge runs now: a config it ran once (`active_at`) and
    /// left isn't applied. A config is reported by its own id, so nothing else makes it applied.
    #[test]
    fn the_config_is_applied_only_while_the_edge_reports_it() {
        let row = named("config", "", B, true);
        // The edge reports `A`: not the named object, and nothing says it is the same config.
        let l = live(&[]);
        let r = derive(std::slice::from_ref(&row), &l, true);
        let c = item(&r, "config", "");
        assert_eq!(
            (c.state, c.applied.as_deref()),
            (ItemState::Pending, Some(short(A).as_str()))
        );
        assert_eq!(c.applied_at.as_deref(), Some("2026-01-01T00:00:05.000000Z"));
        let r = derive(std::slice::from_ref(&row), &l, false);
        assert_eq!(item(&r, "config", "").state, ItemState::Unconfirmed);
        let mut runs = live(&[]);
        runs.versions.as_mut().unwrap().config = short(B);
        let r = derive(std::slice::from_ref(&row), &runs, true);
        assert_eq!(item(&r, "config", "").state, ItemState::Applied);
        runs.versions.as_mut().unwrap().config = short(C);
        let r = derive(std::slice::from_ref(&row), &runs, true);
        assert_eq!(item(&r, "config", "").state, ItemState::Pending);
    }

    /// #169: a rotated secret's envelope is applied only once the edge reports it first in
    /// `have.secrets`; until then it is pending, whatever the rest of the object does, and an
    /// edge that can't use its secrets says why.
    #[test]
    fn a_rotation_is_applied_only_once_the_edge_reports_the_new_envelope() {
        let rows = [named("config", "", A, true), named("secrets", "", C, false)];
        let mut l = live(&[]);
        // The edge runs the config and still uses the envelope before the rotation.
        l.have.secrets = vec![B.into()];
        let r = derive(&rows, &l, true);
        assert_eq!(item(&r, "config", "").state, ItemState::Applied);
        let s = item(&r, "secrets", "");
        assert_eq!(
            (s.state, s.reason, s.applied.as_deref()),
            (ItemState::Pending, Some(Reason::Unknown), Some(B))
        );
        assert_eq!(r.state, ItemState::Pending);
        // Opening it.
        l.have.in_progress.secrets = Some(C.into());
        assert_eq!(
            item(&derive(&rows, &l, true), "secrets", "").reason,
            Some(Reason::Activating)
        );
        // It can't: the edge's own reason shows; a failing bundle elsewhere doesn't hold it.
        l.conditions = vec![picket_api::session::Condition {
            kind: "secrets_unavailable".into(),
            key: None,
            since: Timestamp::UNIX_EPOCH,
            detail: Some(serde_json::json!({"reason": "unopened"})),
        }];
        let s = item(&derive(&rows, &l, true), "secrets", "").clone();
        assert_eq!(
            (s.reason, s.detail.as_deref()),
            (Some(Reason::Retrying), Some("unopened"))
        );
        // Applied: the edge reports the new envelope first.
        l.conditions.clear();
        l.have.secrets = vec![C.into(), B.into()];
        l.have.in_progress.secrets = None;
        let r = derive(&rows, &l, true);
        assert_eq!(item(&r, "secrets", "").state, ItemState::Applied);
        assert_eq!(r.state, ItemState::Applied);
        // Offline: unconfirmed, never applied from what it said before.
        l.have.secrets = vec![B.into()];
        assert_eq!(
            item(&derive(&rows, &l, false), "secrets", "").state,
            ItemState::Unconfirmed
        );
    }

    fn short(id: &str) -> String {
        picket_api::ids::short_id(id).to_owned()
    }

    fn live(bundles: &[(&str, &str)]) -> EdgeLive {
        EdgeLive {
            versions: Some(Versions {
                config: short(A),
                bundles: bundles
                    .iter()
                    .map(|(b, h)| ((*b).to_owned(), BundleVersion::Plain(short(h))))
                    .collect(),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn failure(component: &str, id: Option<&str>, head: Option<&str>, stage: &str) -> ActivationFailure {
        ActivationFailure {
            component: component.into(),
            id: id.map(str::to_owned),
            head: head.map(str::to_owned),
            stage: stage.into(),
            reason: "why".into(),
            attempts: 3,
            ..Default::default()
        }
    }

    fn item<'a>(r: &'a Rollout, kind: &str, target: &str) -> &'a RolloutItem {
        r.items().find(|i| i.kind == kind && i.target == target).unwrap()
    }

    #[test]
    fn what_the_edge_runs_is_applied_and_the_rest_says_why_not() {
        let rows = [
            named("config", "", A, true),
            named("bundle", "ads", B, false),
            named("bundle", "base", C, false),
        ];
        // The edge runs the config and an older head of `ads`; `base` isn't loaded at all.
        let mut l = live(&[("ads", A)]);

        // No word from the edge about its activation: pending, reason unknown.
        let r = derive(&rows, &l, true);
        assert_eq!(item(&r, "config", "").state, ItemState::Applied);
        assert_eq!(item(&r, "config", "").pending_since, None);
        let ads = item(&r, "bundle", "ads");
        assert_eq!(
            (ads.state, ads.reason),
            (ItemState::Pending, Some(Reason::Unknown))
        );
        assert_eq!(ads.applied.as_deref(), Some(short(A).as_str()));
        assert_eq!(ads.pending_since.as_deref(), Some("2026-01-01T00:00:00.000000Z"));
        assert_eq!(r.state, ItemState::Pending);

        // Offline: what core last knew, never "behind".
        let r = derive(&rows, &l, false);
        assert_eq!(item(&r, "config", "").state, ItemState::Applied);
        let ads = item(&r, "bundle", "ads");
        assert_eq!(
            (ads.state, ads.reason),
            (ItemState::Unconfirmed, Some(Reason::Offline))
        );
        assert_eq!(r.state, ItemState::Unconfirmed);

        // Activating, nothing failed.
        l.have.activation = Some(ActivationStatus {
            state: ActivationState::Activating,
            ..Default::default()
        });
        let r = derive(&rows, &l, true);
        assert_eq!(item(&r, "bundle", "ads").reason, Some(Reason::Activating));

        // A fetch that fails and is retried: that bundle waits for its download, the other
        // waits behind it.
        l.have.activation = Some(ActivationStatus {
            state: ActivationState::Retrying,
            failure: Some(failure("bundle", Some("ads"), Some(B), "fetch")),
            ..Default::default()
        });
        let r = derive(&rows, &l, true);
        let ads = item(&r, "bundle", "ads");
        assert_eq!(
            (ads.state, ads.reason),
            (ItemState::Pending, Some(Reason::WaitingForDownload))
        );
        assert_eq!(ads.detail.as_deref(), Some("why"));
        let base = item(&r, "bundle", "base");
        assert_eq!(
            (base.state, base.reason),
            (ItemState::Pending, Some(Reason::BehindFailure))
        );
        assert_eq!(base.detail.as_deref(), Some("bundle ads: why"));

        // Refused for good: failed, over budget when that is the stage.
        for (stage, reason) in [("budget", Reason::OverBudget), ("parse", Reason::Rejected)] {
            l.have.activation = Some(ActivationStatus {
                state: ActivationState::Blocked,
                failure: Some(failure("bundle", Some("ads"), Some(B), stage)),
                ..Default::default()
            });
            let r = derive(&rows, &l, true);
            let ads = item(&r, "bundle", "ads");
            assert_eq!(
                (ads.state, ads.reason),
                (ItemState::Failed, Some(reason)),
                "{stage}"
            );
            assert_eq!(r.state, ItemState::Failed);
        }

        // A failure at an older head of the bundle isn't this version's.
        l.have.activation = Some(ActivationStatus {
            state: ActivationState::Blocked,
            failure: Some(failure("bundle", Some("ads"), Some(A), "parse")),
            ..Default::default()
        });
        let r = derive(&rows, &l, true);
        assert_eq!(item(&r, "bundle", "ads").reason, Some(Reason::BehindFailure));

        // Going back after a failure (#153 §3.7): every part waits for the revert, the one that
        // failed with the edge's words.
        l.have.activation = Some(ActivationStatus {
            state: ActivationState::Reverting,
            failure: Some(failure("bundle", Some("ads"), Some(B), "fetch")),
            ..Default::default()
        });
        let r = derive(&rows, &l, true);
        let ads = item(&r, "bundle", "ads");
        assert_eq!(
            (ads.state, ads.reason, ads.detail.as_deref()),
            (ItemState::Pending, Some(Reason::Reverting), Some("why"))
        );
        let base = item(&r, "bundle", "base");
        assert_eq!(
            (base.state, base.reason, base.detail.as_deref()),
            (ItemState::Pending, Some(Reason::Reverting), None)
        );
        assert_eq!(r.state, ItemState::Pending);
    }

    #[test]
    fn applied_is_not_loaded() {
        let rows = [
            named("config", "", A, true),
            named("bundle", "ads", B, true),
            named("verdict_set", "p1", C, false),
        ];
        let mut l = live(&[("ads", B)]);
        let v = l.versions.as_mut().unwrap();
        v.not_loaded.cold = vec!["ads".into()];
        v.not_loaded.verdict_sets = vec!["p1".into()];
        l.have.activation = Some(ActivationStatus {
            state: ActivationState::Applied,
            not_loaded: vec![
                NotLoadedPart {
                    component: "bundle".into(),
                    id: "ads".into(),
                    reason: "storage_unavailable".into(),
                },
                NotLoadedPart {
                    component: "verdict_set".into(),
                    id: "p1".into(),
                    reason: "fetch: no core".into(),
                },
            ],
            ..Default::default()
        });
        let r = derive(&rows, &l, true);
        // The bundle's head is the published one and the edge reports it active, yet its cold
        // part isn't enforced: pending, not applied.
        let ads = item(&r, "bundle", "ads");
        assert_eq!(
            (ads.state, ads.reason),
            (ItemState::Pending, Some(Reason::StorageUnavailable))
        );
        let p1 = item(&r, "verdict_set", "p1");
        assert_eq!(
            (p1.state, p1.reason),
            (ItemState::Pending, Some(Reason::NotLoaded))
        );
        assert_eq!(p1.detail.as_deref(), Some("fetch: no core"));
        assert_eq!(r.state, ItemState::Pending);

        // Loaded: applied.
        l.versions.as_mut().unwrap().not_loaded = Default::default();
        l.have.verdict_sets.insert("p1".into(), vec![C.into()]);
        l.have.activation.as_mut().unwrap().not_loaded.clear();
        let r = derive(&rows, &l, true);
        assert_eq!(r.state, ItemState::Applied);
    }

    #[test]
    fn a_bundle_running_parts_of_two_heads_is_mixed_and_pending() {
        let rows = [named("bundle", "ads", B, false)];
        let mut l = live(&[]);
        l.versions.as_mut().unwrap().bundles.insert(
            "ads".into(),
            BundleVersion::Parts(BundleParts {
                head: short(B),
                ..Default::default()
            }),
        );
        l.have.activation = Some(ActivationStatus {
            state: ActivationState::Retrying,
            failure: Some(failure("bundle", Some("ads"), Some(B), "fetch")),
            ..Default::default()
        });
        let r = derive(&rows, &l, true);
        let ads = item(&r, "bundle", "ads");
        assert!(ads.mixed);
        assert_eq!(ads.applied, None);
        assert_eq!(
            (ads.state, ads.reason),
            (ItemState::Pending, Some(Reason::WaitingForDownload))
        );
    }

    #[test]
    fn times_from_the_future_are_shown_as_now() {
        let now: Timestamp = "2026-01-01T00:00:00Z".parse().unwrap();
        let later: Timestamp = "2026-01-02T00:00:00Z".parse().unwrap();
        let a = shown(
            &ActivationStatus {
                since: later,
                failure: Some(ActivationFailure {
                    since: later,
                    at: later,
                    ..Default::default()
                }),
                ..Default::default()
            },
            now,
        );
        assert_eq!(a.since, now);
        let f = a.failure.unwrap();
        assert_eq!((f.since, f.at), (now, now));
    }
}
