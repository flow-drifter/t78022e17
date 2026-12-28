//! UniFi network DNS redirection on core (#729): each edge's port-53 NAT intents for
//! its own controller, every NAT rule Picket created, and what edges report back.
//!
//! - **Redirected networks** ([`applied`]): those with a DNS profile in force, unless the network is
//!   a VPN of a kind Picket doesn't redirect ([`picket_api::unifi::Vpn`]). The edge gets them with the
//!   policies in force, in its config. A VPN network has no destination policy.
//! - **Confirmation** ([`suspended`]): a network policy applies only as an operator confirmed
//!   it through `PUT unifi/network-policies`, under the edge's controller generation in force
//!   (`unifi_network_approvals`). A new controller generation, or a change of the policy saved
//!   any other way (an edge save, the edge's settings) suspends it: the edge gets it off until it
//!   is confirmed again.
//! - **Intents** ([`intents`]): each redirected network gets one, for IPv4, keyed by edge, network and
//!   family ([`picket_api::unifi_nat::nat_key`]) and made under the edge's controller generation, listed
//!   in that edge's manifest. Their target is the listener the edge last proved answering for
//!   that network and family ([`note_targets`]), never one core works out from the config, and
//!   only when that report was made under the generation in force and names one of the
//!   network's gateway addresses in the edge's latest read (for an IPsec tunnel, one of a LAN's): a new listener is used only once the
//!   edge proves it, a target from another controller or an address the network no longer has is
//!   never used, and an edge that stops reporting keeps its last target, so the redirect stays
//!   and its queries fail closed.
//! - **Rules** (`unifi_nat_rules`): each rule Picket created, by the random marker that
//!   names its record, as its edge reports them ([`note_rules`]). Listed to the edge whose
//!   controller it is on; one nothing wants ([`wanted_keys`]) is marked for removal, and the edge
//!   removes it only once it proves the rule Picket's. A rule is forgotten only when its edge reads it back
//!   as gone (in a heartbeat, or as `cleanup-unifi` tells [`gone`] during an uninstall), or a person dismisses one Picket can't prove gone ([`dismiss`]); either leaves a
//!   tombstone, so no older report brings it back unless the controller shows it again. An edge keeps
//!   its newest [`MAX_GONE_RULES`].
//! - **Reports**: each edge's latest `unifi_networks` and `applied.controller_nat` come straight
//!   from `edge_status` (`heartbeat_json`, `heartbeat_at`, `applied_json`, loaded into the hub's
//!   live state at start); only proven redirect targets (`unifi_nat_targets`) are kept apart so
//!   they outlive a report without one.
//! - **Policies** ([`rows`]): what `GET unifi/network-policies` lists: every edge's
//!   networks with their policy, status and NAT results, and every rule still to clean up.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use picket_api::unifi::ControllerError;
use picket_api::unifi_nat::{
    AppliedNetwork, Family, GoneRules, GoneRulesAck, MAX_NAT_RULES, NatIntent, NatResult, NatRule, NatState,
    NetworkPolicy, NetworkStatus, RuleState, nat_key,
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};

use super::{BindingState, Inputs, binding_state, routed};
use crate::alerts::{Alerts, Changes};
use crate::config::Model;
use crate::config::model::EdgeDef;
use crate::edge_api::EdgePeer;
use crate::edge_api::api::error;
use crate::error::CoreError;
use crate::state::SharedState;

/// The targets edges reported: (edge, network, family) → (generation, listener).
pub type Targets = BTreeMap<(String, String, Family), (String, SocketAddr)>;

pub fn load_targets(c: &Connection) -> rusqlite::Result<Targets> {
    load_targets_for(c, None)
}

fn load_targets_for(c: &Connection, edge: Option<&str>) -> rusqlite::Result<Targets> {
    let mut st = c.prepare(
        "SELECT edge_id, network_id, family, generation, target FROM unifi_nat_targets
         WHERE ?1 IS NULL OR edge_id = ?1",
    )?;
    let rows = st.query_map([edge], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
        ))
    })?;
    let mut out = Targets::new();
    for row in rows {
        let (e, n, f, g, t) = row?;
        if let (Some(f), Ok(t)) = (Family::parse(&f), t.parse::<SocketAddr>()) {
            out.insert((e, n, f), (g, t));
        }
    }
    Ok(out)
}

fn text<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn parse<T: serde::de::DeserializeOwned + Default>(s: &str) -> T {
    serde_json::from_value(serde_json::Value::String(s.to_owned())).unwrap_or_default()
}

// ---------------------------------------------------------------------------------------------
// Intents and rules for an edge

/// The addresses `network`'s DNS may be redirected to in `edge`'s snapshot: its gateway addresses, or
/// those of the LANs for a tunnel, whose interface has none.
fn gateways(inputs: &Inputs, edge: &str, network: &str) -> Vec<IpAddr> {
    let Some(inv) = inputs.snapshots.get(edge).map(|s| &s.inventory) else {
        return Vec::new();
    };
    match inv.networks.iter().find(|n| n.id == network) {
        Some(n) if n.tunnel.is_some() => super::lan_addresses(inv),
        Some(n) => n
            .subnets
            .iter()
            .filter_map(|s| picket_api::unifi::parse_subnet(s))
            .map(|(a, _)| a.to_canonical())
            .collect(),
        None => Vec::new(),
    }
}

/// The target `edge` proved for `network` in `family`, when it was reported under `generation`
/// and is one of the addresses it may be now ([`gateways`]).
fn target(
    inputs: &Inputs,
    edge: &str,
    network: &str,
    family: Family,
    generation: &str,
) -> Option<SocketAddr> {
    let (g, t) = inputs
        .nat_targets
        .get(&(edge.to_owned(), network.to_owned(), family))?;
    (g == generation && gateways(inputs, edge, network).contains(&t.ip().to_canonical())).then_some(*t)
}

// ---------------------------------------------------------------------------------------------
// Confirmation

/// A policy an operator confirmed (`unifi_network_approvals`), by (edge, network).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approval {
    pub generation: String,
    pub policy: NetworkPolicy,
}

pub type Approvals = BTreeMap<(String, String), Approval>;

pub fn load_approvals(c: &Connection) -> rusqlite::Result<Approvals> {
    approvals(c, None)
}

fn approvals(c: &Connection, edge: Option<&str>) -> rusqlite::Result<Approvals> {
    let mut st = c.prepare(
        "SELECT edge_id, network_id, generation, destination,
                add_entries, granularity, on_full, confirm_before_answer
         FROM unifi_network_approvals
         WHERE ?1 IS NULL OR edge_id = ?1",
    )?;
    let rows = st.query_map([edge], |r| {
        let network: String = r.get(1)?;
        Ok((
            (r.get::<_, String>(0)?, network.clone()),
            Approval {
                generation: r.get(2)?,
                policy: NetworkPolicy {
                    network,
                    destination: parse(&r.get::<_, String>(3)?),
                    add_entries: r.get::<_, i64>(4)? != 0,
                    granularity: parse(&r.get::<_, String>(5)?),
                    on_full: parse(&r.get::<_, String>(6)?),
                    confirm_before_answer: r.get::<_, i64>(7)? != 0,
                },
            },
        ))
    })?;
    rows.collect()
}

/// A general settings save may withdraw or change a policy. Forget the approval in
/// the same transaction so restoring the old settings cannot silently reactivate it.
pub fn retain_approvals(tx: &Transaction<'_>, def: &EdgeDef) -> rusqlite::Result<()> {
    for ((edge, network), approval) in approvals(tx, Some(&def.id))? {
        if def.settings.unifi.networks.contains(&approval.policy) {
            continue;
        }
        tx.execute(
            "DELETE FROM unifi_network_approvals WHERE edge_id = ?1 AND network_id = ?2",
            params![edge, network],
        )?;
    }
    Ok(())
}

/// An operator confirmed `policy` on `edge` under its controller `generation`; a default one is no
/// policy, and forgets the confirmation.
pub fn approve(
    tx: &Transaction<'_>,
    edge: &str,
    generation: &str,
    policy: &NetworkPolicy,
    now: &str,
) -> rusqlite::Result<()> {
    if policy.is_default() {
        tx.execute(
            "DELETE FROM unifi_network_approvals WHERE edge_id = ?1 AND network_id = ?2",
            params![edge, policy.network],
        )?;
        return Ok(());
    }
    tx.execute(
        "INSERT OR REPLACE INTO unifi_network_approvals(
             edge_id, network_id, generation, destination,
             add_entries, granularity, on_full, confirm_before_answer, approved_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            edge,
            policy.network,
            generation,
            text(&policy.destination),
            i64::from(policy.add_entries),
            text(&policy.granularity),
            text(&policy.on_full),
            i64::from(policy.confirm_before_answer),
            now
        ],
    )?;
    Ok(())
}

/// Why `def`'s policy `p` doesn't apply now, if it doesn't: it applies only as an operator
/// confirmed it, under the edge's controller generation in force.
pub fn suspended(inputs: &Inputs, def: &EdgeDef, p: &NetworkPolicy) -> Option<&'static str> {
    if p.is_default() {
        return None;
    }
    let Some(c) = inputs.controller(&def.id) else {
        return Some("the edge has no UniFi controller: the policy is suspended");
    };
    let Some(a) = inputs.approvals.get(&(def.id.clone(), p.network.clone())) else {
        return Some("not confirmed: confirm it (PUT unifi/network-policies) for it to apply");
    };
    if a.generation != c.generation {
        Some("confirmed under another controller: suspended until it is confirmed again")
    } else if a.policy != *p {
        Some("changed since it was confirmed: suspended until it is confirmed again")
    } else {
        None
    }
}

/// The profile binding of each of `edge`'s networks that has one of its own.
fn own_bindings<'a>(inputs: &'a Inputs, edge: &'a str) -> impl Iterator<Item = &'a super::Binding> {
    inputs
        .bindings
        .iter()
        .filter(move |b| b.edge == edge && !b.additional)
}

/// Whether the binding applies now.
fn active(inputs: &Inputs, model: &Model, b: &super::Binding) -> bool {
    let snapshot = inputs.snapshots.get(&b.edge);
    binding_state(b, snapshot, model, &inputs.bindings, inputs.generation(&b.edge)) == BindingState::Active
}

/// Whether `b`'s network is redirected: the binding applies, and the network isn't a VPN of another kind.
fn redirects(inputs: &Inputs, model: &Model, b: &super::Binding) -> bool {
    active(inputs, model, b)
        && inputs.snapshots.get(&b.edge).is_some_and(|s| {
            s.inventory
                .networks
                .iter()
                .any(|n| n.id == b.object && (n.vpn.is_some() || !routed(&n.purpose)))
        })
}

/// `def`'s networks as its edge applies them: each one with a policy (off while suspended) or a
/// DNS profile in force, by id.
pub fn applied(inputs: &Inputs, model: &Model, def: &EdgeDef) -> Vec<AppliedNetwork> {
    let off = |network: &str| AppliedNetwork {
        network: network.to_owned(),
        ..Default::default()
    };
    let networks = inputs.snapshots.get(&def.id).map(|s| &s.inventory.networks);
    let vpn = |id: &str| networks.is_some_and(|l| l.iter().any(|n| n.id == id && routed(&n.purpose)));
    let mut out: BTreeMap<&str, AppliedNetwork> = def
        .settings
        .unifi
        .networks
        .iter()
        .map(|p| {
            let n = match suspended(inputs, def, p) {
                None if !vpn(&p.network) => p.clone().into(),
                _ => off(&p.network),
            };
            (p.network.as_str(), n)
        })
        .collect();
    for b in own_bindings(inputs, &def.id).filter(|b| redirects(inputs, model, b)) {
        out.entry(&b.object).or_insert_with(|| off(&b.object)).redirect = true;
    }
    out.into_values().collect()
}

/// Whether Picket is actively removing any of `def`'s live managed DNS redirect rules on its
/// current controller (`requests` marks them `remove: true` and `proven_now` allows removal).
/// Rules left for an operator (multi-site refusal withholding NAT requests, released after
/// external edits, or unproven under another controller generation) and rules intentionally held in
/// `wanted_keys` do not set this flag so port handovers cannot wedge indefinitely. While a new address
/// isn't proven, a rule still redirects to its port, which must stay open: the flag stays as it is.
pub fn cleanup_pending(inputs: &Inputs, model: &Model, def: &EdgeDef) -> bool {
    let Some(c) = inputs.controller(&def.id).filter(|c| !c.multi_site_refused) else {
        return false;
    };
    let keys = wanted_keys(inputs, model, def);
    inputs.nat_rules.iter().any(|r| {
        r.owner_edge == def.id && r.live() && r.proven_now(Some(&c.generation)) && !keys.contains(&r.key)
    })
}

/// The keys whose rules `def` wants: every intent's, and that of a network whose profile
/// doesn't apply now or whose policy is suspended. Its rules stay as they are until an operator
/// decides, so its DNS fails closed.
pub fn wanted_keys(inputs: &Inputs, model: &Model, def: &EdgeDef) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = intents(inputs, model, def).into_iter().map(|i| i.key).collect();
    if inputs.controller(&def.id).is_none() {
        return out;
    }
    let undecided = |b: &super::Binding| {
        let state = binding_state(
            b,
            inputs.snapshots.get(&b.edge),
            model,
            &inputs.bindings,
            inputs.generation(&b.edge),
        );
        // Only a fresh, non-empty authoritative snapshot for a valid single-site controller can
        // release a missing network's rules for NAT cleanup; stale or empty snapshots fail closed.
        let authoritative_delete = inputs.controller(&b.edge).is_some_and(|c| {
            !c.multi_site_refused
                && inputs.snapshots.get(&b.edge).is_some_and(|s| {
                    !s.ahead_of(inputs.now)
                        && s.expires_at(c) > inputs.now.as_second()
                        && !s.inventory.networks.is_empty()
                })
        });
        if state == BindingState::ObjectMissing && authoritative_delete {
            return false;
        }
        let policy = def.settings.unifi.networks.iter().find(|p| p.network == b.object);
        state != BindingState::Active || policy.is_some_and(|p| suspended(inputs, def, p).is_some())
    };
    for b in own_bindings(inputs, &def.id).filter(|b| undecided(b)) {
        out.insert(nat_key(&def.id, &b.object, Family::Ipv4));
    }
    out
}

/// `def`'s NAT intents under its controller in force, sorted by key.
pub fn intents(inputs: &Inputs, model: &Model, def: &EdgeDef) -> Vec<NatIntent> {
    let Some(c) = inputs.controller(&def.id) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let snap = inputs.snapshots.get(&def.id);
    for n in applied(inputs, model, def).into_iter().filter(|n| n.redirect) {
        let network_name =
            snap.and_then(|s| super::network_name(&s.inventory, &n.network).map(str::to_owned));
        let family = Family::Ipv4;
        out.push(NatIntent {
            key: nat_key(&def.id, &n.network, family),
            generation: c.generation.clone(),
            edge: def.id.clone(),
            network_name,
            family,
            target: target(inputs, &def.id, &n.network, family, &c.generation),
            network: n.network,
        });
    }
    out.sort_by(|a, b| a.key.cmp(&b.key));
    out
}

/// The edge `def`'s NAT requests: its intents, and every rule Picket created on its
/// controller that isn't gone, those nothing wants ([`wanted_keys`]) marked `remove`. Nothing for
/// an edge without a controller or while a multi-site refusal holds.
pub fn requests(inputs: &Inputs, model: &Model, def: &EdgeDef) -> (Vec<NatIntent>, Vec<NatRule>) {
    if inputs.controller(&def.id).is_none_or(|c| c.multi_site_refused) {
        return (Vec::new(), Vec::new());
    }
    let intents = intents(inputs, model, def);
    let keys = wanted_keys(inputs, model, def);
    let rules: Vec<NatRule> = inputs
        .nat_rules
        .iter()
        .filter(|r| r.owner_edge == def.id && r.live())
        .map(|r| NatRule {
            marker: r.marker.clone(),
            key: r.key.clone(),
            generation: r.generation.clone(),
            edge: r.owner_edge.clone(),
            network: r.network.clone(),
            family: r.family,
            rule_id: r.rule_id.clone(),
            target: r.target,
            remove: !keys.contains(&r.key),
            // Identity only: what the edge found goes back in `applied`, and the manifest
            // changes only when a rule's identity does.
            ..Default::default()
        })
        .collect();
    (intents, rules)
}

// ---------------------------------------------------------------------------------------------
// The rules Picket created

/// One row of `unifi_nat_rules`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleRow {
    pub marker: String,
    pub key: String,
    pub owner_edge: String,
    pub network: String,
    pub family: Family,
    pub generation: String,
    pub rule_id: Option<String>,
    pub target: Option<SocketAddr>,
    /// [`RuleState`] as text, or `dismissed`.
    pub state: String,
    pub error: Option<ControllerError>,
    pub reported_by: String,
    pub updated_at: String,
}

/// A rule dismissed by a person.
const DISMISSED: &str = "dismissed";

impl RuleRow {
    fn proven_now(&self, generation: Option<&str>) -> bool {
        generation == Some(self.generation.as_str())
            && matches!(
                self.rule_state(),
                RuleState::Owned | RuleState::Creating | RuleState::Unknown
            )
    }

    /// Not a tombstone (read back as gone, or dismissed).
    pub fn live(&self) -> bool {
        self.state != text(&RuleState::Removed) && self.state != DISMISSED
    }

    fn rule_state(&self) -> RuleState {
        parse(&self.state)
    }
}

const RULE_COLUMNS: &str =
    "marker, intent_key, owner_edge, network_id, family, generation, rule_id, target, state,
    error_code, error_detail, reported_by, updated_at";

fn rule_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RuleRow> {
    let code: Option<String> = r.get(9)?;
    let target: Option<SocketAddr> = r.get::<_, Option<String>>(7)?.and_then(|s| s.parse().ok());
    Ok(RuleRow {
        marker: r.get(0)?,
        key: r.get(1)?,
        owner_edge: r.get(2)?,
        network: r.get(3)?,
        family: Family::parse(&r.get::<_, String>(4)?).unwrap_or_default(),
        generation: r.get(5)?,
        rule_id: r.get(6)?,
        target,
        state: r.get(8)?,
        error: code.map(|code| ControllerError {
            code,
            detail: r.get::<_, Option<String>>(10).ok().flatten().unwrap_or_default(),
        }),
        reported_by: r.get(11)?,
        updated_at: r.get(12)?,
    })
}

/// Every rule that isn't a tombstone.
pub fn load_rules(c: &Connection) -> rusqlite::Result<Vec<RuleRow>> {
    let mut st = c.prepare(&format!(
        "SELECT {RULE_COLUMNS} FROM unifi_nat_rules WHERE state NOT IN ('removed', 'dismissed') ORDER BY marker"
    ))?;
    st.query_map([], rule_row)?.collect()
}

/// The tombstones an edge keeps. An older report can only name rules that were live when the edge made
/// it, at most [`MAX_NAT_RULES`], and as many again leave room for those that ended since.
const MAX_GONE_RULES: usize = 2 * MAX_NAT_RULES;

/// Whether `marker` is a tombstone of one of `edge`'s rules. Asked per marker: an edge may have more
/// tombstones than rules.
pub fn is_tombstone(c: &Connection, edge: &str, marker: &str) -> rusqlite::Result<bool> {
    c.prepare_cached(
        "SELECT 1 FROM unifi_nat_rules
         WHERE marker = ?2 AND owner_edge = ?1 AND state IN ('removed', 'dismissed')",
    )?
    .exists([edge, marker])
}

/// How many of `edge`'s rules aren't tombstones.
fn live_rules(c: &Connection, edge: &str) -> rusqlite::Result<usize> {
    c.query_row(
        "SELECT count(*) FROM unifi_nat_rules
         WHERE owner_edge = ?1 AND state NOT IN ('removed', 'dismissed')",
        [edge],
        |r| r.get(0),
    )
}

fn rule(c: &Connection, marker: &str) -> rusqlite::Result<Option<RuleRow>> {
    c.query_row(
        &format!("SELECT {RULE_COLUMNS} FROM unifi_nat_rules WHERE marker = ?1"),
        [marker],
        rule_row,
    )
    .optional()
}

/// Stores the NAT rules `edge` reported of its own intents on its controller. Only while the edge
/// has a controller does its report change or end a rule core knows; otherwise it only adds one
/// core never heard of. A tombstone comes back only when the edge finds the rule on its
/// controller again. An edge with [`MAX_NAT_RULES`] gets no further one until another is gone or
/// dismissed, as one manifest lists no more: it reports the rule again, and creates it only once
/// core lists it. Returns whether the rules' identity changed (the edge's manifest follows).
pub fn note_rules(
    tx: &Transaction<'_>,
    edge: &str,
    rules: &BTreeMap<String, NatRule>,
    now: &str,
) -> rusqlite::Result<bool> {
    let controller = super::store::controller(tx, edge)?;
    let mut changed = false;
    let mut own: Vec<_> = rules
        .iter()
        .filter(|(m, r)| **m == r.marker && r.edge == edge)
        .collect();
    // Removals first: they make room in the same report.
    own.sort_by_key(|(_, r)| r.state != RuleState::Removed);
    let mut live = live_rules(tx, edge)?;
    for (m, r) in own {
        let before = rule(tx, m)?;
        let write = match (&before, controller.is_some()) {
            (None, _) => r.state != RuleState::Removed,
            // Only the rule's own edge changes or ends it.
            (Some(b), _) if b.owner_edge != edge => false,
            (Some(_), false) => false,
            (Some(b), true) if !b.live() => {
                r.state == RuleState::Owned
                    && controller
                        .as_ref()
                        .is_some_and(|ctl| ctl.generation == r.generation)
            }
            // A removal proven under another generation (another site or console) proves nothing.
            (Some(_), true) => {
                r.state != RuleState::Removed
                    || controller
                        .as_ref()
                        .is_some_and(|ctl| ctl.generation == r.generation)
            }
        };
        let (was, is) = (
            before.as_ref().is_some_and(RuleRow::live),
            r.state != RuleState::Removed,
        );
        if !write || (is && !was && live >= MAX_NAT_RULES) {
            continue;
        }
        live = live + usize::from(is && !was) - usize::from(was && !is);
        // A report without a target keeps the stored one (an edge that couldn't read its rules).
        changed |= before.as_ref().is_none_or(|b| {
            !b.live()
                || b.rule_id != r.rule_id
                || b.generation != r.generation
                || (r.target.is_some() && b.target != r.target)
        }) || r.state == RuleState::Removed;
        tx.execute(
            "INSERT INTO unifi_nat_rules(marker, intent_key, owner_edge, network_id, family, generation,
                 rule_id, target, state, error_code, error_detail, reported_by, first_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?13)
             ON CONFLICT(marker) DO UPDATE SET generation = excluded.generation,
                 rule_id = COALESCE(excluded.rule_id, unifi_nat_rules.rule_id),
                 target = COALESCE(excluded.target, unifi_nat_rules.target),
                 state = excluded.state,
                 error_code = excluded.error_code, error_detail = excluded.error_detail,
                 reported_by = excluded.reported_by, updated_at = excluded.updated_at",
            params![
                m,
                r.key,
                r.edge,
                r.network,
                r.family.as_str(),
                r.generation,
                r.rule_id,
                r.target.map(|t| t.to_string()),
                text(&r.state),
                r.error.as_ref().map(|e| e.code.clone()),
                r.error.as_ref().map(|e| e.detail.clone()),
                edge,
                now,
            ],
        )?;
    }
    if changed {
        trim_tombstones(tx, edge, MAX_GONE_RULES)?;
    }
    Ok(changed)
}

/// Drops all but `edge`'s newest `keep` tombstones.
fn trim_tombstones(tx: &Transaction<'_>, edge: &str, keep: usize) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM unifi_nat_rules WHERE marker IN (SELECT marker FROM unifi_nat_rules
             WHERE owner_edge = ?1 AND state IN ('removed', 'dismissed')
             ORDER BY updated_at DESC, marker LIMIT -1 OFFSET ?2)",
        params![edge, keep],
    )?;
    Ok(())
}

/// `POST /v1/unifi/nat-gone`: a stopped edge's `cleanup-unifi` read these rules back as gone. Taken
/// as a heartbeat's report is ([`note_rules`]).
pub async fn gone(
    State(state): State<SharedState>,
    Extension(peer): Extension<EdgePeer>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let take = take_gone(state.clone(), peer.clone(), headers, body);
    super::ingest::one_upload(&state, "unifi", &peer, take).await
}

async fn take_gone(state: SharedState, peer: EdgePeer, headers: HeaderMap, body: Body) -> Response {
    let report = match super::ingest::decode_upload(
        &state,
        &peer,
        &headers,
        body,
        super::ingest::Kind {
            what: "report",
            of: "a list of NAT rules",
            shape: picket_api::unifi::TOPOLOGY_SHAPE,
        },
        |r: GoneRules| Ok(r),
    )
    .await
    {
        Ok(r) => r,
        Err(r) => return r,
    };
    let now = crate::util::ts(&state.clock.now());
    let (edge, key) = (peer.edge_id.clone(), peer.fingerprint.clone());
    let alerts = state.alerts.clone();
    let stored = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            if !crate::edges::status::key_holds(&tx, &edge, &key)? {
                return Ok::<_, CoreError>(None);
            }
            let mut rules = report.rules;
            crate::edges::messages::sanitize_nat(&mut BTreeMap::new(), &mut rules);
            // A rule missing from another console proves nothing.
            let same_console = super::store::controller(&tx, &edge)?.is_some_and(|c| c.proven())
                && super::store::snapshot_site(&tx, &edge)?.as_deref() == Some(report.site.as_str());
            rules.retain(|_, r| same_console && r.state == RuleState::Removed);
            let changed = note_rules(&tx, &edge, &rules, &now)?;
            let mut ch = Changes::default();
            for marker in rules.keys() {
                if let Some(r) = rule(&tx, marker)?.filter(|r| r.owner_edge == edge && !r.live()) {
                    resolve_cleanup_alert(&tx, &alerts, &r, "removed", &mut ch)?;
                }
            }
            let left = u32::try_from(live_rules(&tx, &edge)?).unwrap_or(u32::MAX);
            tx.commit()?;
            alerts.committed(&ch);
            Ok(Some((GoneRulesAck { left }, changed, ch)))
        })
        .await;
    match stored {
        Ok(Some((ack, changed, ch))) => {
            state.alerts.announce(ch);
            if changed {
                state.edges.publisher.trigger(Some(&peer.edge_id));
            }
            (StatusCode::OK, Json(ack)).into_response()
        }
        Ok(None) => crate::edge_api::api::key_gone(),
        Err(e) => {
            tracing::warn!(edge = %peer.edge_id, error = %e, "the NAT rules an edge's cleanup removed weren't stored");
            super::ingest::retry(error(StatusCode::SERVICE_UNAVAILABLE, "unavailable", "try again"))
        }
    }
}

/// Resolves the `network_cleanup_failed` alert of `gone`'s network and family once no rule of theirs
/// still reports an error. `how` (`dismissed` or `removed`) goes into the alert's detail.
pub fn resolve_cleanup_alert(
    tx: &Transaction<'_>,
    alerts: &Alerts,
    gone: &RuleRow,
    how: &str,
    ch: &mut Changes,
) -> rusqlite::Result<()> {
    let (edge, network, family) = (&gone.owner_edge, &gone.network, gone.family.as_str());
    let failing: i64 = tx.query_row(
        "SELECT count(*) FROM unifi_nat_rules
         WHERE owner_edge = ?1 AND network_id = ?2 AND family = ?3
           AND state NOT IN ('removed', 'dismissed')
           AND error_code IS NOT NULL",
        params![edge, network, family],
        |r| r.get(0),
    )?;
    if failing == 0 {
        alerts.resolve_in(
            tx,
            &format!("network_cleanup_failed:{edge}:{network}:{family}"),
            Some(&serde_json::json!({ how: true, "marker": gone.marker })),
            ch,
        )?;
    }
    Ok(())
}

/// Why a rule can't be dismissed: Picket still proves it its own under the generation in force,
/// and removes it itself.
pub enum DismissError {
    NotFound,
    StillOwned,
}

/// A person dismisses a rule Picket can't prove gone: it becomes a tombstone, or goes with its deleted
/// edge. Only a rule not
/// proven Picket's under its edge's controller generation in force: one released, unproven, of
/// another generation, or whose edge has no controller at all.
pub fn dismiss(
    tx: &Transaction<'_>,
    marker: &str,
    now: &str,
) -> rusqlite::Result<Result<RuleRow, DismissError>> {
    let Some(r) = rule(tx, marker)?.filter(RuleRow::live) else {
        return Ok(Err(DismissError::NotFound));
    };
    let generation = super::store::generation(tx, &r.owner_edge)?;
    if r.proven_now(generation.as_deref()) {
        return Ok(Err(DismissError::StillOwned));
    }
    tx.execute(
        "UPDATE unifi_nat_rules SET state = ?2, updated_at = ?3 WHERE marker = ?1",
        params![marker, DISMISSED, now],
    )?;
    // A deleted edge reports no more: its rule needs no tombstone.
    let edge = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM edges WHERE id = ?1)",
        [&r.owner_edge],
        |r| r.get(0),
    )?;
    trim_tombstones(tx, &r.owner_edge, if edge { MAX_GONE_RULES } else { 0 })?;
    Ok(Ok(r))
}

// ---------------------------------------------------------------------------------------------
// The edges' proven redirect targets

/// Stores the proven redirect targets `edge` reported for its networks. Returns whether a target
/// changed: its intents then change too.
pub fn note_targets(
    tx: &Transaction<'_>,
    edge: &str,
    networks: &[NetworkStatus],
    now: &str,
) -> rusqlite::Result<bool> {
    let before = load_targets_for(tx, Some(edge))?;
    let mut keep = BTreeSet::new();
    for n in networks {
        for f in &n.families {
            if let Some(t) = f.target {
                keep.insert((n.network.clone(), f.family));
                tx.execute(
                    "INSERT OR REPLACE INTO unifi_nat_targets(edge_id, network_id, family, generation, target, target_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![edge, n.network, f.family.as_str(), n.generation, t.to_string(), now],
                )?;
            } else if n.redirect
                // The stored target outlives a report without one only while the network is
                // redirected, and under the generation it was proven in: the port may be another
                // by the time the network is redirected again.
                && before
                    .get(&(edge.to_owned(), n.network.clone(), f.family))
                    .is_some_and(|(g, _)| g == &n.generation)
            {
                keep.insert((n.network.clone(), f.family));
            }
        }
    }
    for (_, network, family) in before.keys() {
        if !keep.contains(&(network.clone(), *family)) {
            tx.execute(
                "DELETE FROM unifi_nat_targets WHERE edge_id = ?1 AND network_id = ?2 AND family = ?3",
                params![edge, network, family.as_str()],
            )?;
        }
    }
    Ok(load_targets_for(tx, Some(edge))? != before)
}

/// An edge is deleted: its stored targets and approvals go, and its rules' tombstones, as it reports no
/// more. The rules Picket created on its controller stay until a person dismisses them.
pub fn forget_edge(tx: &Transaction<'_>, edge: &str) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM unifi_nat_targets WHERE edge_id = ?1", [edge])?;
    tx.execute("DELETE FROM unifi_network_approvals WHERE edge_id = ?1", [edge])?;
    trim_tombstones(tx, edge, 0)
}

// ---------------------------------------------------------------------------------------------
// `GET unifi/network-policies`

/// One edge's network, or a network with a rule still to clean up.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, schemars::JsonSchema)]
pub struct PolicyRow {
    /// The edge (for a cleanup row, the edge the rule was made for, which may be
    /// gone).
    pub edge: String,
    /// The network's controller id.
    pub network: String,
    /// Its name in the edge's latest read; none when the read doesn't have it.
    pub name: Option<String>,
    /// The policy set (the default one when none is).
    pub policy: NetworkPolicy,
    /// Whether its port-53 traffic is redirected to Picket: it has a DNS profile in force.
    pub redirect: bool,
    /// Why the policy doesn't apply now, when it doesn't: it wasn't confirmed through
    /// `PUT unifi/network-policies` as it is, under the edge's controller generation in force. The
    /// edge applies the default one until a `PUT` of the policy confirms it again.
    pub suspended: Option<String>,
    /// What the edge last reported of it under its controller generation in force, while that
    /// report is of the network as it applies now (`redirect` and `policy`, or the default one
    /// while suspended); none before then, or when its report is of another generation.
    pub status: Option<NetworkStatus>,
    /// When that report arrived.
    pub status_at: Option<String>,
    /// Per family, the edge's result for the intent under its controller generation in force;
    /// and one `cleanup_pending` result per rule Picket created that is still to be removed, or
    /// can't be proven gone (`marker` dismisses it).
    pub nat: Vec<NatResult>,
    /// The edge's controller generation in force (a `PUT` must name it); none without a
    /// controller.
    pub generation: Option<String>,
    /// Whether `PUT unifi/network-policies` takes a change of it.
    pub editable: bool,
    /// The saved policy can only be removed because the controller has no complete read yet or the network is missing, disabled or routed.
    pub off_only: bool,
    /// Why it isn't editable, or why its DNS can't be redirected, when so.
    pub reason: Option<String>,
    /// Why `enforce` can't work on it, and what to do, when so.
    pub enforce_warning: Option<String>,
}

/// What [`rows`] reads besides the model and the inputs.
#[derive(Clone, Debug, Default)]
pub struct Reports {
    /// Per edge, its latest `unifi_networks` report and when it arrived.
    pub networks: BTreeMap<String, (Vec<NetworkStatus>, String)>,
    /// Per edge, its latest `applied.controller_nat` results.
    pub results: BTreeMap<String, BTreeMap<String, NatResult>>,
    pub rules: Vec<RuleRow>,
    /// Per edge, the capabilities of the read its snapshot rests on.
    pub capabilities: BTreeMap<String, picket_api::unifi::Capabilities>,
}

/// Loads the persisted half of [`Reports`] (rules and read capabilities); network statuses and
/// NAT results are filled from each edge's live heartbeat.
pub fn load_reports(c: &Connection, edges: &[String]) -> rusqlite::Result<Reports> {
    let mut capabilities = BTreeMap::new();
    for e in edges {
        if let Some(cap) = super::store::site_capabilities(c, e)? {
            capabilities.insert(e.clone(), cap);
        }
    }
    Ok(Reports {
        rules: load_rules(c)?,
        capabilities,
        ..Default::default()
    })
}

fn secs(ts: &str) -> i64 {
    crate::util::parse_ts(ts).map_or(0, |t| t.as_second())
}

/// A rule's `cleanup_pending` result.
fn cleanup(r: &RuleRow, wanted: bool, generation: Option<&str>) -> NatResult {
    let state = r.rule_state();
    let (code, default) = match state {
        RuleState::Unproven => (
            "unproven",
            "created under another controller connection and not found on this one",
        ),
        RuleState::Released => (
            "released",
            "changed outside Picket: Picket no longer changes or removes it",
        ),
        _ if !r.proven_now(generation) => (
            "unproven",
            "ownership has not been verified on the current controller",
        ),
        _ if wanted => (
            "duplicate",
            "a second rule for the same network and family: Picket removes it",
        ),
        _ => (
            "remove_pending",
            "its network has no DNS profile any more: its edge removes it",
        ),
    };
    NatResult {
        state: NatState::CleanupPending,
        key: r.key.clone(),
        generation: r.generation.clone(),
        family: r.family,
        rule_id: r.rule_id.clone(),
        marker: Some(r.marker.clone()),
        error: Some(if r.proven_now(generation) {
            r.error
                .clone()
                .unwrap_or_else(|| ControllerError::new(code, default))
        } else {
            ControllerError::new(code, default)
        }),
        at: secs(&r.updated_at),
        ..Default::default()
    }
}

/// Whether a rule row needs a person or its edge to act on it: no intent wants it,
/// it can't be proven Picket's, or it is a second rule for an intent's key.
fn outstanding(r: &RuleRow, keys: &BTreeSet<String>, primary: &BTreeMap<String, String>) -> bool {
    match r.rule_state() {
        RuleState::Unproven | RuleState::Released => true,
        _ if !keys.contains(&r.key) => true,
        _ => r
            .rule_id
            .as_ref()
            .is_some_and(|id| primary.get(&r.key).is_some_and(|p| p != id)),
    }
}

/// Whether the edge and network can take a policy, and the reason when not.
struct Fit {
    off_only: bool,
    editable: bool,
    reason: Option<String>,
}

fn fit(
    inputs: &Inputs,
    reports: &Reports,
    edge: &str,
    network: Option<&picket_api::unifi::Network>,
    has_policy: bool,
) -> Fit {
    let no = |r: &str| Fit {
        editable: false,
        off_only: false,
        reason: Some(r.to_owned()),
    };
    let off_only = |r: &str| Fit {
        editable: has_policy,
        off_only: has_policy,
        reason: Some(if has_policy {
            format!("{r}: its policy can only be turned off")
        } else {
            r.to_owned()
        }),
    };
    if inputs.controller(edge).is_none() {
        return no("the edge has no UniFi controller");
    }
    if !inputs.snapshots.contains_key(edge) {
        return off_only("no complete read of the edge's controller yet");
    }
    let Some(n) = network else {
        return Fit {
            editable: true,
            off_only: true,
            reason: Some(
                "the network isn't in the edge's latest read: its policy can only be turned off".into(),
            ),
        };
    };
    if !n.enabled {
        return off_only("the network is disabled in UniFi");
    }
    if super::routed(&n.purpose) {
        return off_only("Picket can't limit the destinations of a VPN network");
    }
    let no_nat = reports.capabilities.get(edge).is_some_and(|k| !k.nat);
    Fit {
        editable: true,
        off_only: false,
        reason: no_nat
            .then(|| "the controller has no NAT rule endpoint, so Picket can't redirect DNS".to_owned()),
    }
}

/// What to know about Enforce on a guest network. The edge's helper holds it back there
/// ([`picket_api::helper::GUEST_PORTAL`]).
pub const GUEST_ENFORCE: &str = "Enforce can't work on a guest network in UniFi's Hotspot zone: UniFi checks a guest's \
     sign-in only after its firewall policies, and Picket would let traffic through before that check. Use Monitor or Off, or move \
     the network to another zone in UniFi. Guests have no internet access while a block covers the network.";

/// Why a network has no redirect rule while its edge has [`MAX_NAT_RULES`].
const FULL: &str = "Picket has as many redirect rules on record for this edge as it keeps, so this network's waits. \
     Until then its devices have no DNS: it stops, and doesn't go past Picket. Of the rules listed for cleanup, \
     remove those Picket can't remove itself in UniFi, if they are still there, and dismiss them: Picket tries \
     again once there is room";

/// The rows of `GET unifi/network-policies` (one edge's with `edge`).
pub fn rows(inputs: &Inputs, model: &Model, reports: &Reports, edge: Option<&str>) -> Vec<PolicyRow> {
    // Results of the intents in force only.
    let mut targets: BTreeMap<String, (String, String, Option<SocketAddr>)> = BTreeMap::new();
    let mut keys: BTreeSet<String> = BTreeSet::new();
    for e in model.edges.values() {
        targets.extend(
            intents(inputs, model, e)
                .into_iter()
                .map(|i| (i.key, (i.edge, i.generation, i.target))),
        );
        keys.extend(wanted_keys(inputs, model, e));
    }
    let results: BTreeMap<&str, &NatResult> = reports
        .results
        .iter()
        .flat_map(|(edge, map)| map.iter().map(move |(k, r)| (edge, k, r)))
        .filter(|(edge, k, r)| {
            **k == r.key && targets.get(&r.key) == Some(&((*edge).clone(), r.generation.clone(), r.target))
        })
        .map(|(_, _, r)| (r.key.as_str(), r))
        .collect();
    let primary: BTreeMap<String, String> = results
        .iter()
        .filter_map(|(k, r)| r.rule_id.clone().map(|id| ((*k).to_owned(), id)))
        .collect();
    let mut out: Vec<PolicyRow> = Vec::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    for e in model
        .edges
        .values()
        // An edge without a controller has its saved policies listed, suspended and not editable,
        // until they are cleared.
        .filter(|e| {
            edge.is_none_or(|x| x == e.id)
                && (inputs.controller(&e.id).is_some() || !e.settings.unifi.networks.is_empty())
        })
    {
        let generation = inputs.generation(&e.id).map(str::to_owned);
        let applied = applied(inputs, model, e);
        let snap = inputs.snapshots.get(&e.id);
        let mut nets: Vec<(String, Option<&picket_api::unifi::Network>)> = snap
            .map(|s| {
                s.inventory
                    .networks
                    .iter()
                    .filter(|n| n.purpose != "wan")
                    .map(|n| (n.id.clone(), Some(n)))
                    .collect()
            })
            .unwrap_or_default();
        for p in &e.settings.unifi.networks {
            if !nets.iter().any(|(id, _)| *id == p.network) {
                nets.push((p.network.clone(), None));
            }
        }
        for (id, n) in nets {
            let policy = e
                .settings
                .unifi
                .networks
                .iter()
                .find(|p| p.network == id)
                .cloned()
                .unwrap_or_else(|| NetworkPolicy {
                    network: id.clone(),
                    ..Default::default()
                });
            let f = fit(inputs, reports, &e.id, n, !policy.is_default());
            let suspended = suspended(inputs, e, &policy);
            let key = nat_key(&e.id, &id, Family::Ipv4);
            let mut own = reports.rules.iter().filter(|r| r.owner_edge == e.id);
            let full = own.clone().count() >= MAX_NAT_RULES
                && !own.any(|r| r.key == key && r.proven_now(generation.as_deref()));
            let now = applied.iter().find(|a| a.network == id).cloned();
            let now = now.unwrap_or_else(|| AppliedNetwork {
                network: id.clone(),
                ..Default::default()
            });
            // Only a report of the network as it applies now: an older one proves nothing of it.
            let (status, status_at) = reports
                .networks
                .get(&e.id)
                .and_then(|(reported, reported_at)| {
                    let s = reported.iter().find(|s| {
                        s.network == id
                            && Some(&s.generation) == generation.as_ref()
                            && !s.families.is_empty()
                            && s.redirect == now.redirect
                            && s.destination == now.destination
                    })?;
                    let mut s = s.clone();
                    s.families.sort_by_key(|f| f.family);
                    for fam in &mut s.families {
                        if fam.target.is_none() && now.redirect {
                            fam.target = inputs
                                .nat_targets
                                .get(&(e.id.clone(), id.clone(), fam.family))
                                .filter(|(g, _)| g == &s.generation)
                                .map(|(_, t)| *t);
                        }
                    }
                    Some((s, reported_at.clone()))
                })
                .unzip();
            // Results of the intents in force only: one dropped with its policy says nothing.
            let mut nat: Vec<NatResult> = results
                .get(key.as_str())
                .map(|r| (*r).clone())
                .into_iter()
                .collect();
            nat.extend(
                reports
                    .rules
                    .iter()
                    .filter(|r| r.owner_edge == e.id && r.network == id)
                    .filter(|r| outstanding(r, &keys, &primary))
                    .map(|r| cleanup(r, keys.contains(&r.key), generation.as_deref())),
            );
            seen.insert((e.id.clone(), id.clone()));
            out.push(PolicyRow {
                edge: e.id.clone(),
                network: id,
                name: n.map(|n| n.name.clone()),
                policy,
                redirect: now.redirect,
                suspended: suspended.map(str::to_owned),
                status,
                status_at,
                nat,
                generation: generation.clone(),
                editable: f.editable,
                off_only: f.off_only,
                reason: (now.redirect && full).then(|| FULL.to_owned()).or(f.reason),
                enforce_warning: n
                    .filter(|n| n.purpose == "guest")
                    .map(|_| GUEST_ENFORCE.to_owned()),
            });
        }
    }
    // Rules left over from an edge or network no policy row shows: an edge whose controller was
    // removed, a network gone from the read.
    let mut left: BTreeMap<(String, String), Vec<NatResult>> = BTreeMap::new();
    for r in reports
        .rules
        .iter()
        .filter(|r| edge.is_none_or(|x| x == r.owner_edge))
        .filter(|r| !seen.contains(&(r.owner_edge.clone(), r.network.clone())))
        .filter(|r| outstanding(r, &keys, &primary))
    {
        left.entry((r.owner_edge.clone(), r.network.clone()))
            .or_default()
            .push(cleanup(
                r,
                keys.contains(&r.key),
                inputs.generation(&r.owner_edge),
            ));
    }
    for ((e, network), nat) in left {
        let name = inputs
            .snapshots
            .get(&e)
            .and_then(|s| s.inventory.networks.iter().find(|n| n.id == network))
            .map(|n| n.name.clone());
        out.push(PolicyRow {
            generation: inputs.generation(&e).map(str::to_owned),
            edge: e,
            network: network.clone(),
            name,
            policy: NetworkPolicy {
                network,
                ..Default::default()
            },
            redirect: false,
            suspended: None,
            status: None,
            status_at: None,
            nat,
            editable: false,
            off_only: false,
            reason: Some(
                "outstanding cleanup: no edge redirects this network now; its edge removes the rules it can prove Picket's, and the rest need removing in UniFi and dismissing".into(),
            ),
            enforce_warning: None,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::{Binding, Controller};
    use super::*;
    use crate::config::model::ProfileDef;
    use picket_api::edge_config::FwMode;
    use picket_api::unifi::{Network, SiteInventory, Vpn};
    use picket_api::unifi_nat::{DestinationState, DnsState, FamilyStatus};
    use std::sync::Arc;

    fn edge(id: &str, policies: Vec<NetworkPolicy>) -> EdgeDef {
        let mut e = EdgeDef {
            id: id.into(),
            ..Default::default()
        };
        e.settings.unifi.networks = policies;
        e
    }

    fn pol(n: &str, destination: FwMode) -> NetworkPolicy {
        NetworkPolicy {
            network: n.into(),
            destination,
            add_entries: true,
            granularity: picket_api::edge_config::FwGranularity::PerDevice,
            on_full: picket_api::edge_config::OnFull::ReplyAnyway,
            confirm_before_answer: false,
        }
    }

    /// `network`'s own profile on edge `a`.
    fn binding(network: &str) -> Binding {
        Binding {
            id: format!("b-{network}"),
            generation: "g1".into(),
            edge: "a".into(),
            object: network.into(),
            profile: "p".into(),
            additional: false,
            name_at_bind: network.to_uppercase(),
            created_at: "t".into(),
            updated_at: "t".into(),
        }
    }

    fn net(network: &str, redirect: bool, destination: FwMode) -> AppliedNetwork {
        AppliedNetwork {
            network: network.into(),
            redirect,
            destination,
            add_entries: true,
            granularity: picket_api::edge_config::FwGranularity::PerDevice,
            on_full: picket_api::edge_config::OnFull::ReplyAnyway,
            confirm_before_answer: false,
        }
    }

    fn controller(edge: &str) -> Controller {
        Controller {
            generation: "g1".into(),
            edge: edge.into(),
            url: String::new(),
            api_key_secret: String::new(),
            trust_store: None,
            pin_sha256: None,
            refresh_s: 300,
            max_age_s: 86_400,
            updated_at: String::new(),
            multi_site_refused: false,
            proven_url: String::new(),
        }
    }

    /// Each controller's edge with a read of it; `n1` and `n2` of edge `a` have a profile.
    fn inputs(controllers: Vec<Controller>) -> Inputs {
        let inv = SiteInventory {
            id: "s1".into(),
            networks: ["n1", "n2", "n3"]
                .iter()
                .enumerate()
                .map(|(i, n)| Network {
                    id: (*n).into(),
                    name: n.to_uppercase(),
                    purpose: "corporate".into(),
                    subnets: vec![format!("192.168.{}.1/24", i + 1), format!("fd0{}::1/64", i + 1)],
                    enabled: true,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        let inv = Arc::new(inv);
        let mut i = Inputs {
            bindings: vec![binding("n1"), binding("n2")],
            ..Default::default()
        };
        for c in controllers {
            i.snapshots.insert(
                c.edge.clone(),
                super::super::Snapshot {
                    site: "s1".into(),
                    read_id: "r1".into(),
                    observed_at: jiff::Timestamp::now(),
                    adoption: true,
                    max_age_s: 86_400,
                    inventory: Arc::clone(&inv),
                },
            );
            i.controllers.insert(c.edge.clone(), c);
        }
        i
    }

    fn model() -> Model {
        let mut m = Model::default();
        m.profiles.insert("p".into(), ProfileDef::default());
        for e in [
            edge("a", vec![pol("n1", FwMode::Enforce), pol("n3", FwMode::Monitor)]),
            edge("b", vec![pol("n9", FwMode::Monitor)]),
        ] {
            m.edges.insert(e.id.clone(), e);
        }
        m
    }

    /// Every edge's policies of `m` confirmed under `generation`.
    fn approve_all(i: &mut Inputs, m: &Model, generation: &str) {
        for e in m.edges.values().filter(|e| i.controllers.contains_key(&e.id)) {
            for p in &e.settings.unifi.networks {
                i.approvals.insert(
                    (e.id.clone(), p.network.clone()),
                    Approval {
                        generation: generation.into(),
                        policy: p.clone(),
                    },
                );
            }
        }
    }

    #[test]
    fn an_integrated_edge_gets_its_own_intents_with_proven_targets_of_its_generation() {
        let m = model();
        let mut i = inputs(vec![controller("a")]);
        approve_all(&mut i, &m, "g1");
        let t = |s: &str| s.parse::<SocketAddr>().unwrap();
        i.nat_targets.insert(
            ("a".into(), "n1".into(), Family::Ipv4),
            ("g1".into(), t("192.168.1.1:53")),
        );
        // One that isn't the network's gateway address.
        i.nat_targets.insert(
            ("a".into(), "n2".into(), Family::Ipv4),
            ("g1".into(), t("10.0.0.1:53")),
        );
        assert_eq!(
            requests(&i, &m, &m.edges["b"]),
            (vec![], vec![]),
            "an edge without a controller"
        );
        assert_eq!(requests(&inputs(vec![]), &m, &m.edges["a"]), (vec![], vec![]));
        let (it, _) = requests(&i, &m, &m.edges["a"]);
        // One each, for IPv4: IPv6 DNS is rejected. n2 has no policy; n3 has no profile.
        assert_eq!(it.len(), 2);
        assert!(it.iter().all(|x| x.family == Family::Ipv4));
        let by = |n: &str| it.iter().find(|x| x.network == n).unwrap();
        let n1v4 = by("n1");
        assert_eq!(n1v4.key, nat_key("a", "n1", Family::Ipv4));
        assert_eq!((n1v4.generation.as_str(), n1v4.edge.as_str()), ("g1", "a"));
        assert_eq!(n1v4.target, Some(t("192.168.1.1:53")));
        assert_eq!(by("n2").target, None, "not the network's gateway address");
        i.nat_targets
            .get_mut(&("a".into(), "n1".into(), Family::Ipv4))
            .unwrap()
            .0 = "g0".into();
        let (it, _) = requests(&i, &m, &m.edges["a"]);
        assert!(
            it.iter().all(|x| x.target.is_none()),
            "proven under another generation"
        );
    }

    /// The DNS of an IPsec tunnel goes to a LAN's address, which no other network's may. The one it goes to
    /// now stays first while it is one, though a lower address was added.
    #[test]
    fn a_tunnels_dns_goes_to_a_lans_address() {
        let m = model();
        let mut i = inputs(vec![controller("a")]);
        i.now = i.snapshots["a"].observed_at;
        approve_all(&mut i, &m, "g1");
        let nets = |i: &mut Inputs, f: &dyn Fn(&mut Vec<Network>)| {
            let snap = i.snapshots.get_mut("a").unwrap();
            f(&mut Arc::make_mut(&mut snap.inventory).networks);
        };
        nets(&mut i, &|n| {
            (n[1].purpose, n[1].vpn) = ("site-vpn".into(), Some(Vpn::IpsecSite));
            n[1].subnets.clear();
            n[1].tunnel = Some(picket_api::unifi::Tunnel {
                interface: "vti64".into(),
                remote: vec!["203.0.113.0/24".into()],
            });
        });
        let proven = |i: &mut Inputs, network: &str, t: &str| {
            let key = ("a".into(), network.into(), Family::Ipv4);
            i.nat_targets.insert(key, ("g1".into(), t.parse().unwrap()));
        };
        let state = |i: &Inputs| {
            let (it, _) = requests(i, &m, &m.edges["a"]);
            let target = it.iter().find(|x| x.network == "n2").unwrap().target;
            let a = super::super::issue(i, &m, &m.edges["a"]).unwrap().assignment;
            let targets: Vec<String> = a.networks[1]
                .dns_targets
                .iter()
                .map(ToString::to_string)
                .collect();
            assert!(a.networks[0].dns_targets.is_empty() && a.networks[0].tunnel.is_none());
            (target.map(|t| t.ip().to_string()), targets)
        };
        let all = |l: &[&str]| l.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(state(&i), (None, all(&["192.168.1.1", "192.168.3.1"])));
        proven(&mut i, "n2", "192.168.3.1:5335");
        let now = Some("192.168.3.1".to_owned());
        assert_eq!(state(&i), (now.clone(), all(&["192.168.3.1", "192.168.1.1"])));
        // Not the address of a guest network, a disabled one or the site's own.
        nets(&mut i, &|n| n[0].purpose = "guest".into());
        assert_eq!(state(&i), (now, all(&["192.168.3.1"])));
        nets(&mut i, &|n| n[2].enabled = false);
        assert_eq!(state(&i), (None, vec![]));
        proven(&mut i, "n2", "203.0.113.1:5335");
        assert_eq!(state(&i).0, None);
        // A LAN's own redirect goes to its own address only.
        nets(&mut i, &|n| {
            n[0].purpose = "corporate".into();
            n[2].enabled = true;
        });
        proven(&mut i, "n1", "192.168.3.1:5335");
        let (it, _) = requests(&i, &m, &m.edges["a"]);
        assert_eq!(it.iter().find(|x| x.network == "n1").unwrap().target, None);
    }

    fn owned(network: &str) -> RuleRow {
        RuleRow {
            marker: network.into(),
            key: nat_key("a", network, Family::Ipv4),
            owner_edge: "a".into(),
            network: network.into(),
            family: Family::Ipv4,
            generation: "g1".into(),
            rule_id: Some("r1".into()),
            target: None,
            state: text(&RuleState::Owned),
            error: None,
            reported_by: "a".into(),
            updated_at: "t".into(),
        }
    }

    /// A network is redirected exactly while its DNS profile applies. One whose profile waits for
    /// an operator keeps its rules, so its DNS fails closed; one whose profile was taken away
    /// loses them.
    #[test]
    fn a_redirect_follows_the_networks_profile() {
        let mut m = model();
        m.edges.get_mut("a").unwrap().settings.unifi.networks.clear();
        let a = &m.edges["a"];
        let mut i = inputs(vec![controller("a")]);
        i.nat_rules = vec![owned("n1")];
        let redirected = |i: &Inputs, m: &Model| -> Vec<String> {
            let on = applied(i, m, a).into_iter().filter(|n| n.redirect);
            on.map(|n| n.network).collect()
        };
        let removed = |i: &Inputs| requests(i, &m, a).1[0].remove;
        assert_eq!(redirected(&i, &m), ["n1", "n2"]);
        assert!(!removed(&i));
        // An additional profile redirects nothing, nor does one that is gone.
        i.bindings[1].additional = true;
        assert_eq!(redirected(&i, &m), ["n1"]);
        assert!(redirected(&i, &Model::default()).is_empty());
        // Bound under another controller: not redirected, its rules kept.
        i.bindings[0].generation = "g0".into();
        assert!(redirected(&i, &m).is_empty() && requests(&i, &m, a).0.is_empty());
        assert!(!removed(&i));
        // A WireGuard server's network is redirected as any other. Another VPN isn't: one that became
        // such loses its rules.
        i.bindings[0].generation = "g1".into();
        let vpn = |i: &mut Inputs, purpose: &str, vpn| {
            let snap = i.snapshots.get_mut("a").unwrap();
            let n = &mut Arc::make_mut(&mut snap.inventory).networks[0];
            (n.purpose, n.vpn) = (purpose.into(), vpn);
        };
        vpn(&mut i, "remote-user-vpn", Some(Vpn::WireguardServer));
        assert_eq!(redirected(&i, &m), ["n1"]);
        assert!(!removed(&i));
        for purpose in ["remote-user-vpn", "site-vpn", "vpn-client"] {
            vpn(&mut i, purpose, None);
            assert!(redirected(&i, &m).is_empty(), "{purpose}");
            assert!(removed(&i), "{purpose}");
        }
        // No profile any more.
        i.bindings.clear();
        assert!(removed(&i));
    }

    /// A network that became a VPN keeps its redirect, but no destination policy confirmed before.
    #[test]
    fn a_vpn_network_has_no_destination_policy() {
        let m = model();
        let mut i = inputs(vec![controller("a")]);
        approve_all(&mut i, &m, "g1");
        let n1 = |i: &Inputs| applied(i, &m, &m.edges["a"]).swap_remove(0);
        assert_eq!(n1(&i), net("n1", true, FwMode::Enforce));
        let snap = i.snapshots.get_mut("a").unwrap();
        let n = &mut Arc::make_mut(&mut snap.inventory).networks[0];
        (n.purpose, n.vpn) = ("remote-user-vpn".into(), Some(Vpn::WireguardServer));
        assert_eq!(n1(&i), net("n1", true, FwMode::Off));
    }

    /// A policy applies only as confirmed under the edge's controller generation in force.
    /// Confirmed under another generation, or changed since: the edge gets the default one, and the
    /// network's rules stay until it is confirmed again.
    #[test]
    fn a_policy_applies_only_as_confirmed_under_the_controller_in_force() {
        use FwMode::{Enforce, Monitor, Off};
        let m = model();
        let a = &m.edges["a"];
        let mut i = inputs(vec![controller("a")]);
        i.nat_rules = vec![owned("n1")];
        let why =
            |i: &Inputs, e: &EdgeDef| suspended(i, e, &e.settings.unifi.networks[0]).unwrap_or_default();
        // Confirmed under the old generation: suspended, the rule kept.
        approve_all(&mut i, &m, "g0");
        assert!(why(&i, a).contains("another controller"));
        assert_eq!(suspended(&i, a, &pol("n2", Off)), None, "no policy");
        let default = [net("n1", true, Off), net("n2", true, Off), net("n3", false, Off)];
        assert_eq!(applied(&i, &m, a), default);
        let (it, rules) = requests(&i, &m, a);
        assert_eq!((it.len(), rules.len(), rules[0].remove), (2, 1, false));
        // Confirmed again: in force.
        approve_all(&mut i, &m, "g1");
        let confirmed = [
            net("n1", true, Enforce),
            net("n2", true, Off),
            net("n3", false, Monitor),
        ];
        assert_eq!(applied(&i, &m, a), confirmed);
        // Changed since (an edge save): that one alone is suspended.
        let mut m2 = m.clone();
        m2.edges.get_mut("a").unwrap().settings.unifi.networks[0].destination = Monitor;
        assert!(why(&i, &m2.edges["a"]).contains("changed"));
        assert_eq!(applied(&i, &m2, &m2.edges["a"])[0], default[0]);
        assert_eq!(applied(&i, &m2, &m2.edges["a"])[2], confirmed[2]);
        // No confirmation at all, or no controller.
        i.approvals.clear();
        assert!(why(&i, a).contains("not confirmed"));
        assert!(why(&inputs(vec![]), a).contains("no UniFi controller"));
    }

    fn rule(marker: &str, key: &str, state: RuleState, generation: &str) -> NatRule {
        NatRule {
            marker: marker.into(),
            key: key.into(),
            generation: generation.into(),
            edge: "a".into(),
            network: "n1".into(),
            family: Family::Ipv4,
            rule_id: Some(format!("{marker}00000000")),
            state,
            at: 1,
            ..Default::default()
        }
    }

    fn db() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(crate::db::schema::CORE.sql).unwrap();
        c.execute(
            "INSERT INTO unifi_controllers(edge_id, generation, url, api_key_secret, refresh_s, max_age_s, updated_at, proven_url)
             VALUES ('a', 'g1', 'https://x', 'k', 300, 86400, 't', 'https://x')",
            [],
        )
        .unwrap();
        c.execute(
            "INSERT INTO edges(id, name, key_sha256, settings_json, created_at) VALUES ('a', 'a', 'k', '{}', 't')",
            [],
        )
        .unwrap();
        c
    }

    #[test]
    fn only_the_rules_edge_changes_or_ends_a_rule_and_tombstones_stay() {
        let mut c = db();
        let tx = c.transaction().unwrap();
        let one = |m: &str, r: NatRule| BTreeMap::from([(m.to_owned(), r)]);
        let k = nat_key("a", "n1", Family::Ipv4);
        // Another edge's report of a's rule is ignored: a's rules are on a's controller.
        assert!(
            !note_rules(
                &tx,
                "x",
                &one(
                    "aaaaaaaaaaaaaaaa",
                    rule("aaaaaaaaaaaaaaaa", &k, RuleState::Owned, "g0")
                ),
                "t0"
            )
            .unwrap()
        );
        assert!(load_rules(&tx).unwrap().is_empty());
        // A create core never heard of is added.
        assert!(
            note_rules(
                &tx,
                "a",
                &one(
                    "aaaaaaaaaaaaaaaa",
                    rule("aaaaaaaaaaaaaaaa", &k, RuleState::Owned, "g0")
                ),
                "t1"
            )
            .unwrap()
        );
        assert_eq!(load_rules(&tx).unwrap().len(), 1);
        // The edge reads it back as gone: a tombstone.
        let mut gone = rule("aaaaaaaaaaaaaaaa", &k, RuleState::Removed, "g0");
        gone.generation = "g1".into();
        assert!(note_rules(&tx, "a", &one("aaaaaaaaaaaaaaaa", gone), "t3").unwrap());
        assert!(load_rules(&tx).unwrap().is_empty());
        // A stale report doesn't bring it back; nor does an unproven one.
        for (st, g) in [(RuleState::Owned, "g0"), (RuleState::Unproven, "g0")] {
            assert!(
                !note_rules(
                    &tx,
                    "a",
                    &one("aaaaaaaaaaaaaaaa", rule("aaaaaaaaaaaaaaaa", &k, st, g)),
                    "t4"
                )
                .unwrap()
            );
        }
        assert!(load_rules(&tx).unwrap().is_empty());
        // Found on the controller again: back.
        assert!(
            note_rules(
                &tx,
                "a",
                &one(
                    "aaaaaaaaaaaaaaaa",
                    rule("aaaaaaaaaaaaaaaa", &k, RuleState::Owned, "g1")
                ),
                "t6"
            )
            .unwrap()
        );
        assert_eq!(load_rules(&tx).unwrap().len(), 1);
        // Another edge with its own controller can't change or end a's live rule,
        // whatever it claims; a's own report still can.
        tx.execute(
            "INSERT INTO unifi_controllers(edge_id, generation, url, api_key_secret, refresh_s, max_age_s, updated_at, proven_url)
             VALUES ('x', 'g1', 'https://y', 'k', 300, 86400, 't', 'https://y')",
            [],
        )
        .unwrap();
        let mut foreign = rule("aaaaaaaaaaaaaaaa", &k, RuleState::Removed, "g1");
        foreign.edge = "x".into();
        assert!(!note_rules(&tx, "x", &one("aaaaaaaaaaaaaaaa", foreign), "t6b").unwrap());
        let kept = load_rules(&tx).unwrap();
        assert_eq!(
            (
                kept.len(),
                kept[0].owner_edge.as_str(),
                kept[0].reported_by.as_str()
            ),
            (1, "a", "a")
        );
    }

    /// An edge's rules that aren't gone are bounded, whatever it reports. A full set still takes
    /// changes and removals, a removal makes room in the same report, and rules that are gone
    /// don't count, however many there have been.
    #[test]
    fn an_edge_keeps_a_bounded_number_of_rules_and_removals_make_room() {
        let mut c = db();
        let tx = c.transaction().unwrap();
        let k = nat_key("a", "n1", Family::Ipv4);
        let m = |i: usize| format!("{i:016x}");
        let report = |ids: std::ops::Range<usize>, state: RuleState| -> BTreeMap<String, NatRule> {
            ids.map(|i| (m(i), rule(&m(i), &k, state, "g1"))).collect()
        };
        let live = || load_rules(&tx).unwrap().len();
        // Twice as many come and go as may be there at once.
        for start in [0, MAX_NAT_RULES] {
            let all = start..start + MAX_NAT_RULES;
            assert!(note_rules(&tx, "a", &report(all.clone(), RuleState::Owned), "t").unwrap());
            assert_eq!(live(), MAX_NAT_RULES);
            assert!(note_rules(&tx, "a", &report(all, RuleState::Removed), "t").unwrap());
            assert_eq!(live(), 0);
        }

        let first = 2 * MAX_NAT_RULES;
        let next = first + MAX_NAT_RULES;
        note_rules(&tx, "a", &report(first..next, RuleState::Owned), "t").unwrap();
        // Neither a new rule nor one that comes back gets in.
        let mut more = report(next..next + 1, RuleState::Creating);
        more.extend(report(0..1, RuleState::Owned));
        assert!(!note_rules(&tx, "a", &more, "t").unwrap());
        assert_eq!(live(), MAX_NAT_RULES);
        // One it has is still changed.
        note_rules(&tx, "a", &report(first..first + 1, RuleState::Released), "t").unwrap();
        assert_eq!(super::rule(&tx, &m(first)).unwrap().unwrap().state, "released");
        // The removed one sorts after the new one.
        let mut swap = report(next - 1..next, RuleState::Removed);
        swap.extend(report(0..1, RuleState::Owned));
        assert!(note_rules(&tx, "a", &swap, "t").unwrap());
        assert_eq!(live(), MAX_NAT_RULES);
        assert!(super::rule(&tx, &m(0)).unwrap().unwrap().live());
        assert!(!super::rule(&tx, &m(next - 1)).unwrap().unwrap().live());
        // Another edge has room of its own.
        let mut other = rule(&m(next), &k, RuleState::Creating, "g1");
        other.edge = "x".into();
        assert!(note_rules(&tx, "x", &BTreeMap::from([(m(next), other)]), "t").unwrap());
        // And reading them doesn't go through the ones that are gone.
        let plan: String = tx
            .query_row(
                "EXPLAIN QUERY PLAN SELECT marker FROM unifi_nat_rules
                 WHERE state NOT IN ('removed', 'dismissed') ORDER BY marker",
                [],
                |r| r.get(3),
            )
            .unwrap();
        assert!(plan.contains("unifi_nat_rules_live"), "{plan}");
    }

    /// Rules that come and go leave a bounded number of tombstones, the newest: one dismissed last stays
    /// however old its rule is, and still keeps an old report from bringing the rule back. Those of a
    /// deleted edge go, and its live rules stay.
    #[test]
    fn tombstones_are_bounded_and_go_with_their_edge() {
        let mut c = db();
        let tx = c.transaction().unwrap();
        let k = nat_key("a", "n1", Family::Ipv4);
        let m = |i: usize| format!("{i:016x}");
        let report = |ids: std::ops::Range<usize>, state: RuleState| -> BTreeMap<String, NatRule> {
            ids.map(|i| (m(i), rule(&m(i), &k, state, "g1"))).collect()
        };
        let gone = || -> usize {
            let sql = "SELECT count(*) FROM unifi_nat_rules WHERE state IN ('removed', 'dismissed')";
            tx.query_row(sql, [], |r| r.get(0)).unwrap()
        };
        // The oldest rule, and one that stays live.
        note_rules(&tx, "a", &report(0..2, RuleState::Unproven), "t00").unwrap();
        for round in 1..5 {
            let ids = round * MAX_NAT_RULES..(round + 1) * MAX_NAT_RULES - 2;
            note_rules(
                &tx,
                "a",
                &report(ids.clone(), RuleState::Owned),
                &format!("t{round}0"),
            )
            .unwrap();
            if round == 4 {
                assert!(dismiss(&tx, &m(0), "t41").unwrap().is_ok());
                assert_eq!(gone(), MAX_GONE_RULES, "a dismissal makes no more either");
            }
            note_rules(&tx, "a", &report(ids, RuleState::Removed), &format!("t{round}2")).unwrap();
        }
        assert_eq!(gone(), MAX_GONE_RULES);
        assert!(!is_tombstone(&tx, "a", &m(MAX_NAT_RULES)).unwrap(), "the oldest");
        assert!(is_tombstone(&tx, "a", &m(0)).unwrap(), "dismissed just now");
        assert!(!note_rules(&tx, "a", &report(0..1, RuleState::Unproven), "t50").unwrap());
        assert_eq!(load_rules(&tx).unwrap().len(), 1);

        forget_edge(&tx, "x").unwrap();
        assert_eq!(gone(), MAX_GONE_RULES, "another edge's");
        forget_edge(&tx, "a").unwrap();
        tx.execute("DELETE FROM edges WHERE id = 'a'", []).unwrap();
        assert_eq!((gone(), load_rules(&tx).unwrap().len()), (0, 1));
        assert!(dismiss(&tx, &m(1), "t60").unwrap().is_ok());
        assert_eq!((gone(), load_rules(&tx).unwrap().len()), (0, 0));
    }

    #[test]
    fn a_report_without_a_target_keeps_the_stored_one() {
        let mut c = db();
        let tx = c.transaction().unwrap();
        let k = nat_key("a", "n1", Family::Ipv4);
        let m = "1111111111111111";
        let target: SocketAddr = "192.168.1.1:5353".parse().unwrap();
        let owned = NatRule {
            target: Some(target),
            ..rule(m, &k, RuleState::Owned, "g1")
        };
        assert!(note_rules(&tx, "a", &BTreeMap::from([(m.to_owned(), owned)]), "t1").unwrap());
        let unread = NatRule {
            target: None,
            ..rule(m, &k, RuleState::Unknown, "g1")
        };
        assert!(!note_rules(&tx, "a", &BTreeMap::from([(m.to_owned(), unread)]), "t2").unwrap());
        assert_eq!(load_rules(&tx).unwrap()[0].target, Some(target));
    }

    #[test]
    fn only_a_rule_not_proven_now_is_dismissed() {
        let mut c = db();
        let tx = c.transaction().unwrap();
        let k = nat_key("a", "n1", Family::Ipv4);
        for (m, st, g) in [
            ("1111111111111111", RuleState::Owned, "g1"),
            ("2222222222222222", RuleState::Unproven, "g0"),
            ("3333333333333333", RuleState::Owned, "g0"),
            ("4444444444444444", RuleState::Released, "g1"),
        ] {
            note_rules(
                &tx,
                "a",
                &BTreeMap::from([(m.to_owned(), rule(m, &k, st, g))]),
                "t",
            )
            .unwrap();
        }
        assert!(matches!(
            dismiss(&tx, "1111111111111111", "t").unwrap(),
            Err(DismissError::StillOwned)
        ));
        assert!(matches!(
            dismiss(&tx, "9999999999999999", "t").unwrap(),
            Err(DismissError::NotFound)
        ));
        for m in ["2222222222222222", "3333333333333333", "4444444444444444"] {
            let mut item = super::rule(&tx, m).unwrap().unwrap();
            item.error = Some(ControllerError::new("timeout", "read failed"));
            for generation in [None, Some("g1")] {
                let shown = cleanup(&item, false, generation);
                assert!(matches!(
                    shown.error.unwrap().code.as_str(),
                    "unproven" | "released"
                ));
            }
            assert!(dismiss(&tx, m, "t").unwrap().is_ok(), "{m}");
        }
        assert!(matches!(
            dismiss(&tx, "2222222222222222", "t").unwrap(),
            Err(DismissError::NotFound)
        ));
        assert_eq!(load_rules(&tx).unwrap().len(), 1);
    }

    #[test]
    fn rules_no_intent_wants_are_marked_for_removal_and_listed_as_cleanup() {
        let m = model();
        let mut i = inputs(vec![controller("a")]);
        approve_all(&mut i, &m, "g1");
        let k1 = nat_key("a", "n1", Family::Ipv4);
        let row = |marker: &str, key: &str, edge: &str, network: &str, state: &str| RuleRow {
            marker: marker.into(),
            key: key.into(),
            owner_edge: edge.into(),
            network: network.into(),
            family: Family::Ipv4,
            generation: "g1".into(),
            rule_id: Some(format!("{marker}00000000")),
            target: None,
            state: state.into(),
            error: None,
            reported_by: "a".into(),
            updated_at: "2026-12-13T00:00:00Z".into(),
        };
        i.nat_rules = vec![
            row("1111111111111111", &k1, "a", "n1", "owned"),
            row(
                "2222222222222222",
                &nat_key("a", "n3", Family::Ipv4),
                "a",
                "n3",
                "owned",
            ),
            row(
                "3333333333333333",
                &nat_key("gone", "n1", Family::Ipv4),
                "gone",
                "n1",
                "unproven",
            ),
        ];
        assert!(cleanup_pending(&i, &m, &m.edges["a"]));
        assert!(!cleanup_pending(&i, &m, &m.edges["b"]));
        // Rules Picket will not remove (removed, released, unproven, or of an edge without
        // a controller) must not hold `cleanup_pending` indefinitely.
        for state in ["removed", "released", "unproven"] {
            i.nat_rules[1].state = state.into();
            assert!(!cleanup_pending(&i, &m, &m.edges["a"]), "state={state}");
        }
        i.nat_rules[1].state = "owned".into();
        if let Some(c) = i.controllers.get_mut("a") {
            c.proven_url = "https://before.example".into();
        }
        assert!(
            cleanup_pending(&i, &m, &m.edges["a"]),
            "the rule redirects as long as its removal waits for a new address to be proven"
        );
        if let Some(c) = i.controllers.get_mut("a") {
            c.proven_url.clone_from(&c.url);
            c.multi_site_refused = true;
        }
        assert!(
            !cleanup_pending(&i, &m, &m.edges["a"]),
            "multi-site refusal withholds NAT removals and must not wedge cleanup_pending"
        );
        if let Some(c) = i.controllers.get_mut("a") {
            c.multi_site_refused = false;
        }
        let saved_ctl = i.controllers.remove("a");
        assert!(!cleanup_pending(&i, &m, &m.edges["a"]));
        if let Some(c) = saved_ctl {
            i.controllers.insert("a".into(), c);
        }
        // Only the edge's own rules: the deleted edge's rule isn't on its controller.
        let (_, rules) = requests(&i, &m, &m.edges["a"]);
        let remove: BTreeMap<&str, bool> = rules.iter().map(|r| (r.marker.as_str(), r.remove)).collect();
        assert_eq!(
            remove,
            BTreeMap::from([("1111111111111111", false), ("2222222222222222", true)])
        );
        assert!(
            rules
                .iter()
                .all(|r| r.state == RuleState::Owned && r.error.is_none()),
            "identity only"
        );

        let reports = Reports {
            rules: i.nat_rules.clone(),
            ..Default::default()
        };
        let rs = rows(&i, &m, &reports, Some("a"));
        let n3 = rs.iter().find(|r| r.network == "n3").unwrap();
        assert_eq!(n3.nat.len(), 1);
        assert_eq!(n3.nat[0].state, NatState::CleanupPending);
        assert_eq!(n3.nat[0].marker.as_deref(), Some("2222222222222222"));
        let n1 = rs.iter().find(|r| r.network == "n1" && r.edge == "a").unwrap();
        assert!(n1.nat.is_empty(), "wanted and not a duplicate: no cleanup");
        assert!(n1.editable && n1.redirect && !n3.redirect, "{n1:?}");
        // The deleted edge's rule shows as its own row, only without a filter or with its edge.
        assert!(!rs.iter().any(|r| r.edge == "gone"));
        let all = rows(&i, &m, &reports, None);
        let left = all.iter().find(|r| r.edge == "gone").unwrap();
        assert!(!left.editable);
        assert_eq!(left.nat[0].error.as_ref().unwrap().code, "unproven");
        // Edge b has no controller: its saved policy is listed, suspended and not editable.
        let n9 = all.iter().find(|r| r.edge == "b").unwrap();
        assert_eq!(n9.network, "n9");
        assert!(n9.suspended.is_some() && !n9.editable, "{n9:?}");
        assert_eq!(all.iter().filter(|r| r.edge == "b").count(), 1);
    }

    #[test]
    fn targets_follow_reports_of_their_generation() {
        let mut c = rusqlite::Connection::open_in_memory().unwrap();
        c.execute_batch(crate::db::schema::CORE.sql).unwrap();
        let tx = c.transaction().unwrap();
        let report = |target: Option<&str>, generation: &str| {
            vec![NetworkStatus {
                network: "n1".into(),
                generation: generation.into(),
                redirect: true,
                families: vec![FamilyStatus {
                    family: Family::Ipv4,
                    target: target.map(|t| t.parse().unwrap()),
                    ..Default::default()
                }],
                ..Default::default()
            }]
        };
        let key = ("a".to_owned(), "n1".to_owned(), Family::Ipv4);
        assert!(note_targets(&tx, "a", &report(Some("192.168.1.1:53"), "g1"), "t1").unwrap());
        assert!(
            !note_targets(&tx, "a", &report(None, "g1"), "t2").unwrap(),
            "kept"
        );
        assert_eq!(
            load_targets(&tx).unwrap()[&key].1,
            "192.168.1.1:53".parse().unwrap()
        );
        // Another generation without a target: the old one goes.
        assert!(note_targets(&tx, "a", &report(None, "g2"), "t3").unwrap());
        assert!(load_targets(&tx).unwrap().is_empty());
        assert!(note_targets(&tx, "a", &report(Some("192.168.1.1:5353"), "g2"), "t4").unwrap());
        assert_eq!(load_targets(&tx).unwrap()[&key].0, "g2");
        // No longer redirected, while the network keeps a policy: no target to come back to.
        let mut off = report(None, "g2");
        off[0].redirect = false;
        assert!(note_targets(&tx, "a", &off, "t5").unwrap());
        assert!(load_targets(&tx).unwrap().is_empty());
        assert!(note_targets(&tx, "a", &report(Some("192.168.1.1:53"), "g2"), "t6").unwrap());
        assert!(note_targets(&tx, "a", &[], "t7").unwrap(), "the network is gone");
        assert!(load_targets(&tx).unwrap().is_empty());
    }

    /// Enforce can't work on a guest network, and its row says so before anyone chooses it.
    #[test]
    fn a_guest_networks_row_warns_of_enforce() {
        let mut i = inputs(vec![controller("a")]);
        let snapshot = i.snapshots.get_mut("a").unwrap();
        let mut inventory = (*snapshot.inventory).clone();
        inventory.networks[1].purpose = "guest".into();
        snapshot.inventory = Arc::new(inventory);
        let rows = rows(&i, &model(), &Reports::default(), Some("a"));
        let warning = |network: &str| {
            let row = rows.iter().find(|r| r.network == network).unwrap();
            assert!(row.editable, "Monitor and Off work");
            serde_json::to_value(row).unwrap()["enforce_warning"].clone()
        };
        assert!(warning("n2").as_str().unwrap().contains("Use Monitor or Off"));
        assert!(warning("n1").is_null());
    }

    #[test]
    fn rows_project_live_heartbeat_status_and_results_with_sticky_targets() {
        let mut m = model();
        m.edges.get_mut("a").unwrap().settings.unifi.networks.clear();
        let target: SocketAddr = "192.168.1.1:5353".parse().unwrap();
        let mut i = inputs(vec![controller("a")]);
        i.nat_targets
            .insert(("a".into(), "n1".into(), Family::Ipv4), ("g1".into(), target));
        let k = nat_key("a", "n1", Family::Ipv4);

        let live_net = |generation: &str, dns: DnsState, target: Option<SocketAddr>| NetworkStatus {
            network: "n1".into(),
            generation: generation.into(),
            redirect: true,
            destination: FwMode::Off,
            interface: Some("br0".into()),
            ingress_reason: None,
            families: vec![FamilyStatus {
                family: Family::Ipv4,
                dns,
                dns_reason: None,
                target,
                destination: DestinationState::Off,
                destination_reason: None,
            }],
        };

        let mut reports = Reports::default();
        reports.networks.insert(
            "a".into(),
            (vec![live_net("g1", DnsState::Redirect, None)], "t2".into()),
        );
        // Only the owning edge's result matching generation, key and target counts.
        reports.results.insert(
            "a".into(),
            BTreeMap::from([(
                k.clone(),
                NatResult {
                    key: k.clone(),
                    generation: "g1".into(),
                    family: Family::Ipv4,
                    state: NatState::Verified,
                    target: Some(target),
                    ..Default::default()
                },
            )]),
        );
        reports.results.insert(
            "b".into(),
            BTreeMap::from([(
                k.clone(),
                NatResult {
                    key: k.clone(),
                    generation: "g1".into(),
                    family: Family::Ipv4,
                    state: NatState::Failed,
                    target: Some(target),
                    ..Default::default()
                },
            )]),
        );

        let rs = rows(&i, &m, &reports, Some("a"));
        let n1 = rs.iter().find(|r| r.network == "n1").unwrap();
        let status = n1.status.as_ref().unwrap();
        assert_eq!(status.families[0].dns, DnsState::Redirect);
        assert_eq!(status.families[0].target, Some(target), "sticky target carried");
        assert_eq!(n1.status_at.as_deref(), Some("t2"));
        assert_eq!(n1.nat.len(), 1);
        assert_eq!(n1.nat[0].state, NatState::Verified);

        // Stale generation report is ignored.
        reports.networks.insert(
            "a".into(),
            (vec![live_net("g0", DnsState::Redirect, None)], "t3".into()),
        );
        let rs = rows(&i, &m, &reports, Some("a"));
        let n1 = rs.iter().find(|r| r.network == "n1").unwrap();
        assert!(n1.status.is_none());
        assert!(n1.status_at.is_none());
    }

    #[test]
    fn applied_network_carries_per_network_firewall_policy_and_global_grace() {
        use picket_api::edge_config::{FwGranularity, OnFull};
        let a = AppliedNetwork {
            network: "n1".into(),
            redirect: true,
            destination: FwMode::Enforce,
            add_entries: true,
            granularity: FwGranularity::Global,
            on_full: OnFull::Servfail,
            confirm_before_answer: true,
        };
        let fw0 = a.firewall(0);
        assert!(fw0.add_entries);
        assert_eq!(fw0.grace_s, 0);
        assert_eq!(fw0.granularity, FwGranularity::Global);
        assert_eq!(fw0.on_full, OnFull::Servfail);
        assert!(fw0.confirm_before_answer);

        let fw_max = a.firewall(86_400);
        assert_eq!(fw_max.grace_s, 86_400);
    }

    #[test]
    fn wanted_keys_holds_missing_network_when_snapshot_is_stale_or_empty() {
        let m = model();
        let mut i = inputs(vec![controller("a")]);
        i.now = jiff::Timestamp::now();
        // n_deleted is absent from the snapshot ("n1".."n3"), so its binding is ObjectMissing.
        i.bindings.push(Binding {
            id: "b-missing".into(),
            generation: "g1".into(),
            edge: "a".into(),
            object: "n_deleted".into(),
            profile: "p".into(),
            additional: false,
            name_at_bind: "Guest".into(),
            created_at: "t".into(),
            updated_at: "t".into(),
        });
        let def = &m.edges["a"];
        let k_missing = nat_key("a", "n_deleted", Family::Ipv4);

        // Fresh, non-empty snapshot releases confirmed-missing network for cleanup.
        assert!(!wanted_keys(&i, &m, def).contains(&k_missing));

        // Expired snapshot must fail closed and hold the rule.
        let mut stale = i.clone();
        stale.now =
            jiff::Timestamp::from_second(stale.snapshots["a"].expires_at(&stale.controllers["a"]) + 10)
                .unwrap();
        assert!(wanted_keys(&stale, &m, def).contains(&k_missing));

        // Empty network list snapshot must also fail closed and hold the rule.
        let mut empty = i.clone();
        let mut inv = (*empty.snapshots["a"].inventory).clone();
        inv.networks.clear();
        empty.snapshots.get_mut("a").unwrap().inventory = Arc::new(inv);
        assert!(wanted_keys(&empty, &m, def).contains(&k_missing));
    }
}
