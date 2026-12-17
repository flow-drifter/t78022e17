//! UniFi network DNS redirection on core (#729): each edge's port-53 NAT intents for
//! its own controller, every NAT rule Picket created, and what edges report back.
//!
//! - **Redirected networks** ([`applied`]): those with a DNS profile in force, unless the network is
//!   routed. The edge gets them with the policies in force, in its config.
//! - **Confirmation** ([`suspended`]): a network policy applies only as an operator confirmed
//!   it through `PUT unifi/network-policies`, under the edge's controller generation in force
//!   (`unifi_network_approvals`). A new controller generation, or a change of the policy saved
//!   any other way (an edge save, the edge's settings) suspends it: the edge gets it off until it
//!   is confirmed again.
//! - **Intents** ([`intents`]): each redirected network gets one per redirected family, keyed by
//!   edge, network and family
//!   ([`picket_api::unifi_nat::nat_key`]) and made under the edge's controller generation, listed
//!   in that edge's manifest. Their target is the listener the edge last proved answering for
//!   that network and family ([`note_networks`]), never one core works out from the config, and
//!   only when that report was made under the generation in force and names one of the
//!   network's gateway addresses in the edge's latest read: a new listener is used only once the
//!   edge proves it, a target from another controller or an address the network no longer has is
//!   never used, and an edge that stops reporting keeps its last target, so the redirect stays
//!   and its queries fail closed.
//! - **Rules** (`unifi_nat_rules`): each rule Picket created, by the random marker its
//!   description carries, as its edge reports them ([`note_reports`]). Listed to the edge whose
//!   controller it is on; one nothing wants ([`wanted_keys`]) is marked for removal, and the edge
//!   removes it only once it proves the rule Picket's. A rule is forgotten only when its edge reads it back
//!   as gone, or a person dismisses one Picket can't prove gone ([`dismiss`]); either leaves a
//!   tombstone, so no older report brings it back unless the controller shows it again.
//! - **Reports**: each edge's `unifi_networks` (`unifi_network_status`) and its
//!   `applied.controller_nat` (`unifi_nat_results`), kept only under the generation they were
//!   made in.
//! - **Policies** ([`rows`]): what `GET unifi/network-policies` lists: every edge's
//!   networks with their policy, status and NAT results, and every rule still to clean up.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};

use picket_api::unifi::ControllerError;
use picket_api::unifi_nat::{
    AppliedNetwork, DestinationState, DnsState, Family, FamilyStatus, MAX_NAT_RULES, NatIntent, NatResult,
    NatRule, NatState, NetworkPolicy, NetworkStatus, RuleState, nat_key,
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};

use super::{BindingState, Inputs, binding_state, routed};
use crate::config::Model;
use crate::config::model::EdgeDef;

/// The targets edges reported: (edge, network, family) → (generation, listener).
pub type Targets = BTreeMap<(String, String, Family), (String, SocketAddr)>;

pub fn load_targets(c: &Connection) -> rusqlite::Result<Targets> {
    let mut st = c.prepare(
        "SELECT edge_id, network_id, family, generation, target FROM unifi_network_status WHERE target IS NOT NULL",
    )?;
    let rows = st.query_map([], |r| {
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

/// The network's gateway addresses in `edge`'s snapshot.
fn gateways(inputs: &Inputs, edge: &str, network: &str) -> Vec<IpAddr> {
    inputs
        .snapshots
        .get(edge)
        .and_then(|s| s.inventory.networks.iter().find(|n| n.id == network))
        .map(|n| {
            n.subnets
                .iter()
                .filter_map(|s| picket_api::unifi::parse_subnet(s))
                .map(|(a, _)| a.to_canonical())
                .collect()
        })
        .unwrap_or_default()
}

/// The target `edge` proved for `network` in `family`, when it was reported under `generation`
/// and is one of the network's gateway addresses now.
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
        "SELECT edge_id, network_id, generation, ipv6, destination FROM unifi_network_approvals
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
                    ipv6: parse(&r.get::<_, String>(3)?),
                    destination: parse(&r.get::<_, String>(4)?),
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
        "INSERT OR REPLACE INTO unifi_network_approvals(edge_id, network_id, generation, ipv6, destination,
             approved_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            edge,
            policy.network,
            generation,
            text(&policy.ipv6),
            text(&policy.destination),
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

/// Whether `b`'s network is redirected: the binding applies, and the network has a local ingress.
fn redirects(inputs: &Inputs, model: &Model, b: &super::Binding) -> bool {
    active(inputs, model, b)
        && inputs.snapshots.get(&b.edge).is_some_and(|s| {
            s.inventory
                .networks
                .iter()
                .any(|n| n.id == b.object && !routed(&n.purpose))
        })
}

/// `def`'s networks as its edge applies them: each one with a policy (off while suspended) or a
/// DNS profile in force, by id.
pub fn applied(inputs: &Inputs, model: &Model, def: &EdgeDef) -> Vec<AppliedNetwork> {
    let off = |network: &str| AppliedNetwork {
        network: network.to_owned(),
        ..Default::default()
    };
    let mut out: BTreeMap<&str, AppliedNetwork> = def
        .settings
        .unifi
        .networks
        .iter()
        .map(|p| {
            let n = match suspended(inputs, def, p) {
                None => p.clone().into(),
                Some(_) => off(&p.network),
            };
            (p.network.as_str(), n)
        })
        .collect();
    for b in own_bindings(inputs, &def.id).filter(|b| redirects(inputs, model, b)) {
        out.entry(&b.object).or_insert_with(|| off(&b.object)).redirect = true;
    }
    out.into_values().collect()
}

/// The keys whose rules `def` wants: every intent's, and both families' of a network whose profile
/// doesn't apply now or whose policy is suspended. Its rules stay as they are until an operator
/// decides, so its DNS fails closed.
pub fn wanted_keys(inputs: &Inputs, model: &Model, def: &EdgeDef) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = intents(inputs, model, def).into_iter().map(|i| i.key).collect();
    if inputs.controller(&def.id).is_none() {
        return out;
    }
    let undecided = |b: &super::Binding| {
        let policy = def.settings.unifi.networks.iter().find(|p| p.network == b.object);
        !active(inputs, model, b) || policy.is_some_and(|p| suspended(inputs, def, p).is_some())
    };
    for b in own_bindings(inputs, &def.id).filter(|b| undecided(b)) {
        out.extend(Family::BOTH.iter().map(|f| nat_key(&def.id, &b.object, *f)));
    }
    out
}

/// `def`'s NAT intents under its controller in force, sorted by key.
pub fn intents(inputs: &Inputs, model: &Model, def: &EdgeDef) -> Vec<NatIntent> {
    let Some(c) = inputs.controller(&def.id) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for n in applied(inputs, model, def) {
        for f in n.redirected() {
            out.push(NatIntent {
                key: nat_key(&def.id, &n.network, *f),
                generation: c.generation.clone(),
                edge: def.id.clone(),
                network: n.network.clone(),
                family: *f,
                target: target(inputs, &def.id, &n.network, *f, &c.generation),
            });
        }
    }
    out.sort_by(|a, b| a.key.cmp(&b.key));
    out
}

/// The edge `def`'s NAT requests: its intents, and every rule Picket created on its
/// controller that isn't gone, those nothing wants ([`wanted_keys`]) marked `remove`. Nothing for
/// an edge without a controller.
pub fn requests(inputs: &Inputs, model: &Model, def: &EdgeDef) -> (Vec<NatIntent>, Vec<NatRule>) {
    if inputs.controller(&def.id).is_none() {
        return (Vec::new(), Vec::new());
    }
    let intents = intents(inputs, model, def);
    let keys = wanted_keys(inputs, model, def);
    let mut rules: Vec<NatRule> = inputs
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
            remove: !keys.contains(&r.key),
            // Identity only: what the edge found goes back in `applied`, and the manifest
            // changes only when a rule's identity does.
            ..Default::default()
        })
        .collect();
    if rules.len() > MAX_NAT_RULES {
        // Removals first: the rest wait for room.
        rules.sort_by_key(|r| !r.remove);
        tracing::warn!(
            edge = %def.id,
            rules = rules.len(),
            "more Picket NAT rules than a manifest carries"
        );
        rules.truncate(MAX_NAT_RULES);
        rules.sort_by(|a, b| a.marker.cmp(&b.marker));
    }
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

const RULE_COLUMNS: &str = "marker, intent_key, owner_edge, network_id, family, generation, rule_id, state,
    error_code, error_detail, reported_by, updated_at";

fn rule_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RuleRow> {
    let code: Option<String> = r.get(8)?;
    Ok(RuleRow {
        marker: r.get(0)?,
        key: r.get(1)?,
        owner_edge: r.get(2)?,
        network: r.get(3)?,
        family: Family::parse(&r.get::<_, String>(4)?).unwrap_or_default(),
        generation: r.get(5)?,
        rule_id: r.get(6)?,
        state: r.get(7)?,
        error: code.map(|code| ControllerError {
            code,
            detail: r.get::<_, Option<String>>(9).ok().flatten().unwrap_or_default(),
        }),
        reported_by: r.get(10)?,
        updated_at: r.get(11)?,
    })
}

/// Every rule that isn't a tombstone.
pub fn load_rules(c: &Connection) -> rusqlite::Result<Vec<RuleRow>> {
    let mut st = c.prepare(&format!(
        "SELECT {RULE_COLUMNS} FROM unifi_nat_rules WHERE state NOT IN ('removed', 'dismissed') ORDER BY marker"
    ))?;
    st.query_map([], rule_row)?.collect()
}

fn rule(c: &Connection, marker: &str) -> rusqlite::Result<Option<RuleRow>> {
    c.query_row(
        &format!("SELECT {RULE_COLUMNS} FROM unifi_nat_rules WHERE marker = ?1"),
        [marker],
        rule_row,
    )
    .optional()
}

/// Stores what `edge` reported of the NAT work on its controller: its results under the
/// generation in force, and the rules of its own intents it found or holds. Only while the edge
/// has a controller does its report change or end a rule core knows; otherwise it only adds one
/// core never heard of. A tombstone comes back only when the edge finds the rule on its
/// controller again. Returns whether the rules' identity changed (the edge's manifest follows).
pub fn note_reports(
    tx: &Transaction<'_>,
    edge: &str,
    results: &BTreeMap<String, NatResult>,
    rules: &BTreeMap<String, NatRule>,
    now: &str,
) -> rusqlite::Result<bool> {
    let controller = super::store::controller(tx, edge)?;
    if let Some(c) = &controller {
        tx.execute("DELETE FROM unifi_nat_results WHERE edge_id = ?1", [edge])?;
        for (k, r) in results
            .iter()
            .filter(|(k, r)| r.generation == c.generation && **k == r.key)
        {
            tx.execute(
                "INSERT OR REPLACE INTO unifi_nat_results(intent_key, edge_id, generation, family, state, rule_id,
                     marker, conflicts, drift, error_code, error_detail, checked_at, reported_at, target)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                params![
                    k,
                    edge,
                    r.generation,
                    r.family.as_str(),
                    text(&r.state),
                    r.rule_id,
                    r.marker,
                    r.conflicts.join(" "),
                    r.drift,
                    r.error.as_ref().map(|e| e.code.clone()),
                    r.error.as_ref().map(|e| e.detail.clone()),
                    r.at,
                    now,
                    r.target.map(|t| t.to_string()),
                ],
            )?;
        }
    }
    let mut changed = false;
    for (m, r) in rules.iter().filter(|(m, r)| **m == r.marker && r.edge == edge) {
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
        if !write {
            continue;
        }
        changed |= before
            .as_ref()
            .is_none_or(|b| !b.live() || b.rule_id != r.rule_id || b.generation != r.generation)
            || r.state == RuleState::Removed;
        tx.execute(
            "INSERT INTO unifi_nat_rules(marker, intent_key, owner_edge, network_id, family, generation,
                 rule_id, state, error_code, error_detail, reported_by, first_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12)
             ON CONFLICT(marker) DO UPDATE SET generation = excluded.generation,
                 rule_id = COALESCE(excluded.rule_id, unifi_nat_rules.rule_id), state = excluded.state,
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
                text(&r.state),
                r.error.as_ref().map(|e| e.code.clone()),
                r.error.as_ref().map(|e| e.detail.clone()),
                edge,
                now,
            ],
        )?;
    }
    Ok(changed)
}

/// Why a rule can't be dismissed: Picket still proves it its own under the generation in force,
/// and removes it itself.
pub enum DismissError {
    NotFound,
    StillOwned,
}

/// A person dismisses a rule Picket can't prove gone: it becomes a tombstone. Only a rule not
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
    Ok(Ok(r))
}

// ---------------------------------------------------------------------------------------------
// The edges' reports

/// Stores what `edge` reported of its networks. Returns whether a target changed: its intents
/// then change too.
pub fn note_networks(
    tx: &Transaction<'_>,
    edge: &str,
    networks: &[NetworkStatus],
    now: &str,
) -> rusqlite::Result<bool> {
    let before = load_targets(tx)?;
    // Networks the edge no longer reports go, targets included.
    let keep: Vec<String> = networks.iter().map(|n| n.network.clone()).collect();
    let mut st = tx.prepare("SELECT DISTINCT network_id FROM unifi_network_status WHERE edge_id = ?1")?;
    let stored: Vec<String> = st
        .query_map([edge], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for n in stored.iter().filter(|n| !keep.contains(n)) {
        tx.execute(
            "DELETE FROM unifi_network_status WHERE edge_id = ?1 AND network_id = ?2",
            params![edge, n],
        )?;
    }
    for n in networks {
        let applied = AppliedNetwork {
            network: n.network.clone(),
            redirect: n.redirect,
            ipv6: n.ipv6,
            destination: n.destination,
        };
        for f in &n.families {
            // The stored target outlives a report without one only while the family is
            // redirected, and under the generation it was proven in: the port may be another
            // by the time the family is redirected again.
            let keep = applied.redirected().contains(&f.family);
            tx.execute(
                "INSERT INTO unifi_network_status(edge_id, network_id, family, generation, interface, ingress_reason,
                     dns_state, dns_reason, destination_state, destination_reason, target, target_at, reported_at,
                     redirect, ipv6, destination)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, CASE WHEN ?11 IS NULL THEN NULL ELSE ?12 END, ?12,
                     ?13, ?14, ?15)
                 ON CONFLICT(edge_id, network_id, family) DO UPDATE SET
                     redirect = excluded.redirect, ipv6 = excluded.ipv6, destination = excluded.destination,
                     interface = excluded.interface, ingress_reason = excluded.ingress_reason,
                     dns_state = excluded.dns_state, dns_reason = excluded.dns_reason,
                     destination_state = excluded.destination_state,
                     destination_reason = excluded.destination_reason,
                     target = CASE WHEN ?16 AND excluded.generation = unifi_network_status.generation
                         THEN COALESCE(excluded.target, unifi_network_status.target) ELSE excluded.target END,
                     target_at = CASE WHEN ?16 AND excluded.generation = unifi_network_status.generation
                         THEN COALESCE(excluded.target_at, unifi_network_status.target_at) ELSE excluded.target_at END,
                     generation = excluded.generation,
                     reported_at = excluded.reported_at",
                params![
                    edge,
                    n.network,
                    f.family.as_str(),
                    n.generation,
                    n.interface,
                    n.ingress_reason,
                    text(&f.dns),
                    f.dns_reason,
                    text(&f.destination),
                    f.destination_reason,
                    f.target.map(|t| t.to_string()),
                    now,
                    n.redirect,
                    text(&n.ipv6),
                    text(&n.destination),
                    keep,
                ],
            )?;
        }
    }
    Ok(load_targets(tx)? != before)
}

/// An edge is deleted: its reports go. The rules Picket created on its controller stay until a
/// person dismisses them.
pub fn forget_edge(tx: &Transaction<'_>, edge: &str) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM unifi_network_status WHERE edge_id = ?1", [edge])?;
    tx.execute("DELETE FROM unifi_network_approvals WHERE edge_id = ?1", [edge])?;
    Ok(())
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
    /// The saved policy can only be removed because the network is missing, disabled or routed.
    pub off_only: bool,
    /// Why it isn't editable, or why its DNS can't be redirected, when so.
    pub reason: Option<String>,
}

/// What [`rows`] reads besides the model and the inputs.
#[derive(Clone, Debug, Default)]
pub struct Reports {
    pub status: Vec<StatusRow>,
    /// By the edge that reported each.
    pub results: Vec<(String, NatResult)>,
    pub rules: Vec<RuleRow>,
    /// Per edge, the capabilities of the read its snapshot rests on.
    pub capabilities: BTreeMap<String, picket_api::unifi::Capabilities>,
}

/// One row of `unifi_network_status`.
#[derive(Clone, Debug, Default)]
pub struct StatusRow {
    pub edge: String,
    pub network: String,
    pub family: Family,
    pub generation: String,
    pub interface: Option<String>,
    pub ingress_reason: Option<String>,
    pub dns: DnsState,
    pub dns_reason: Option<String>,
    pub destination: DestinationState,
    pub destination_reason: Option<String>,
    pub target: Option<SocketAddr>,
    pub reported_at: String,
    /// The network as the edge applied it when it reported.
    pub applied: AppliedNetwork,
}

/// Loads [`Reports`].
pub fn load_reports(c: &Connection, edges: &[String]) -> rusqlite::Result<Reports> {
    let mut st = c.prepare(
        "SELECT edge_id, network_id, family, generation, interface, ingress_reason, dns_state, dns_reason,
            destination_state, destination_reason, target, reported_at, redirect, ipv6, destination
         FROM unifi_network_status ORDER BY edge_id, network_id, family",
    )?;
    let status = st
        .query_map([], |r| {
            let network: String = r.get(1)?;
            Ok(StatusRow {
                edge: r.get(0)?,
                network: network.clone(),
                family: Family::parse(&r.get::<_, String>(2)?).unwrap_or_default(),
                generation: r.get(3)?,
                interface: r.get(4)?,
                ingress_reason: r.get(5)?,
                dns: parse(&r.get::<_, String>(6)?),
                dns_reason: r.get(7)?,
                destination: parse(&r.get::<_, String>(8)?),
                destination_reason: r.get(9)?,
                target: r.get::<_, Option<String>>(10)?.and_then(|t| t.parse().ok()),
                reported_at: r.get(11)?,
                applied: AppliedNetwork {
                    network,
                    redirect: r.get(12)?,
                    ipv6: parse(&r.get::<_, String>(13)?),
                    destination: parse(&r.get::<_, String>(14)?),
                },
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut st = c.prepare(
        "SELECT intent_key, generation, family, state, rule_id, marker, conflicts, drift, error_code,
            error_detail, checked_at, target, edge_id
         FROM unifi_nat_results ORDER BY edge_id, intent_key",
    )?;
    let results = st
        .query_map([], |r| {
            let code: Option<String> = r.get(8)?;
            Ok((
                r.get(12)?,
                NatResult {
                    key: r.get(0)?,
                    generation: r.get(1)?,
                    family: Family::parse(&r.get::<_, String>(2)?).unwrap_or_default(),
                    state: parse(&r.get::<_, String>(3)?),
                    rule_id: r.get(4)?,
                    marker: r.get(5)?,
                    conflicts: r
                        .get::<_, String>(6)?
                        .split_whitespace()
                        .map(str::to_owned)
                        .collect(),
                    drift: r.get(7)?,
                    error: code.map(|code| ControllerError {
                        code,
                        detail: r.get::<_, Option<String>>(9).ok().flatten().unwrap_or_default(),
                    }),
                    at: r.get(10)?,
                    target: r.get::<_, Option<String>>(11)?.and_then(|t| t.parse().ok()),
                },
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut capabilities = BTreeMap::new();
    for e in edges {
        if let Some(c) = super::store::site_capabilities(c, e)? {
            capabilities.insert(e.clone(), c);
        }
    }
    Ok(Reports {
        status,
        results,
        rules: load_rules(c)?,
        capabilities,
    })
}

/// Overlays an edge's newer live heartbeat network statuses onto `reports` for UI reads without
/// writing to SQLite. Preserves the persisted rows when they are at least as fresh as
/// `reported_at`, and carries forward a redirected family's proven target under the same
/// generation identically to [`note_networks`].
pub fn overlay_live_status(
    reports: &mut Reports,
    edge: &str,
    networks: &[NetworkStatus],
    reported_at: jiff::Timestamp,
) {
    let persisted_max = reports
        .status
        .iter()
        .filter(|r| r.edge == edge)
        .filter_map(|r| crate::util::parse_ts(&r.reported_at))
        .max();
    if persisted_max.is_some_and(|p| reported_at <= p) {
        return;
    }
    let prev_targets: BTreeMap<(String, Family), (String, Option<SocketAddr>)> = reports
        .status
        .iter()
        .filter(|r| r.edge == edge)
        .map(|r| ((r.network.clone(), r.family), (r.generation.clone(), r.target)))
        .collect();
    reports.status.retain(|r| r.edge != edge);
    let reported_s = crate::util::ts(&reported_at);
    // Deduplicate by (network, family) with last-write-wins, matching `unifi_network_status`'s
    // primary key and `ORDER BY network_id, family`.
    let mut live_rows: BTreeMap<(String, &'static str), StatusRow> = BTreeMap::new();
    for n in networks {
        let applied = AppliedNetwork {
            network: n.network.clone(),
            redirect: n.redirect,
            ipv6: n.ipv6,
            destination: n.destination,
        };
        for f in &n.families {
            let keep = applied.redirected().contains(&f.family);
            let target = f.target.or_else(|| {
                keep.then(|| {
                    prev_targets
                        .get(&(n.network.clone(), f.family))
                        .filter(|(g, _)| g == &n.generation)
                        .and_then(|(_, t)| *t)
                })
                .flatten()
            });
            live_rows.insert(
                (n.network.clone(), f.family.as_str()),
                StatusRow {
                    edge: edge.to_owned(),
                    network: n.network.clone(),
                    family: f.family,
                    generation: n.generation.clone(),
                    interface: n.interface.clone(),
                    ingress_reason: n.ingress_reason.clone(),
                    dns: f.dns,
                    dns_reason: f.dns_reason.clone(),
                    destination: f.destination,
                    destination_reason: f.destination_reason.clone(),
                    target,
                    reported_at: reported_s.clone(),
                    applied: applied.clone(),
                },
            );
        }
    }
    reports.status.extend(live_rows.into_values());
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
            "its network has no DNS profile any more, or its IPv6 DNS is rejected: its edge removes it",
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
    if inputs.controller(edge).is_none() {
        return no("the edge has no UniFi controller");
    }
    if !inputs.snapshots.contains_key(edge) {
        return no("no complete read of the edge's controller yet");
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
    let off_only = |r: &str| Fit {
        editable: has_policy,
        off_only: has_policy,
        reason: Some(if has_policy {
            format!("{r}: its policy can only be turned off")
        } else {
            r.to_owned()
        }),
    };
    if !n.enabled {
        return off_only("the network is disabled in UniFi");
    }
    if super::routed(&n.purpose) {
        return off_only("a routed (VPN) network has no local ingress to redirect or filter");
    }
    let no_nat = reports.capabilities.get(edge).is_some_and(|k| !k.nat);
    Fit {
        editable: true,
        off_only: false,
        reason: no_nat
            .then(|| "the controller has no NAT rule endpoint, so Picket can't redirect DNS".to_owned()),
    }
}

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
        .filter(|(edge, r)| targets.get(&r.key) == Some(&(edge.clone(), r.generation.clone(), r.target)))
        .map(|(_, r)| (r.key.as_str(), r))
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
        // An edge whose controller was removed keeps its saved policies listed, suspended and not
        // editable, until they are cleared.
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
            let now = applied.iter().find(|a| a.network == id).cloned();
            let now = now.unwrap_or_else(|| AppliedNetwork {
                network: id.clone(),
                ..Default::default()
            });
            // Only a report of the network as it applies now: an older one proves nothing of it.
            let status_rows: Vec<&StatusRow> = reports
                .status
                .iter()
                .filter(|s| s.edge == e.id && s.network == id && Some(&s.generation) == generation.as_ref())
                .collect();
            let current = !status_rows.is_empty() && status_rows.iter().all(|s| s.applied == now);
            let status = current.then(|| NetworkStatus {
                network: id.clone(),
                generation: status_rows[0].generation.clone(),
                redirect: now.redirect,
                ipv6: now.ipv6,
                destination: now.destination,
                interface: status_rows[0].interface.clone(),
                ingress_reason: status_rows[0].ingress_reason.clone(),
                families: status_rows
                    .iter()
                    .map(|s| FamilyStatus {
                        family: s.family,
                        dns: s.dns,
                        dns_reason: s.dns_reason.clone(),
                        target: s.target,
                        destination: s.destination,
                        destination_reason: s.destination_reason.clone(),
                    })
                    .collect(),
            });
            let status_at = status
                .is_some()
                .then(|| status_rows.iter().map(|s| s.reported_at.clone()).max())
                .flatten();
            // Results of the intents in force only: one dropped with its policy says nothing.
            let mut nat: Vec<NatResult> = Family::BOTH
                .iter()
                .map(|f| nat_key(&e.id, &id, *f))
                .filter_map(|k| results.get(k.as_str()).map(|r| (*r).clone()))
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
                reason: f.reason,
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
    use picket_api::unifi::{Network, SiteInventory};
    use picket_api::unifi_nat::Ipv6Dns;
    use std::sync::Arc;

    fn edge(id: &str, policies: Vec<NetworkPolicy>) -> EdgeDef {
        let mut e = EdgeDef {
            id: id.into(),
            ..Default::default()
        };
        e.settings.unifi.networks = policies;
        e
    }

    fn pol(n: &str, ipv6: Ipv6Dns, destination: FwMode) -> NetworkPolicy {
        NetworkPolicy {
            network: n.into(),
            ipv6,
            destination,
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

    fn net(network: &str, redirect: bool, ipv6: Ipv6Dns, destination: FwMode) -> AppliedNetwork {
        AppliedNetwork {
            network: network.into(),
            redirect,
            ipv6,
            destination,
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
            edge(
                "a",
                vec![
                    pol("n1", Ipv6Dns::Redirect, FwMode::Off),
                    pol("n3", Ipv6Dns::Reject, FwMode::Monitor),
                ],
            ),
            edge("b", vec![pol("n9", Ipv6Dns::Reject, FwMode::Monitor)]),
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
        // Another generation's target, and one that isn't the network's gateway address.
        i.nat_targets.insert(
            ("a".into(), "n1".into(), Family::Ipv6),
            ("g0".into(), t("[fd01::1]:53")),
        );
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
        // n1 both families, n2 (no policy) IPv4 only; n3 has no profile.
        assert_eq!(it.len(), 3);
        let by = |n: &str, f: Family| it.iter().find(|x| x.network == n && x.family == f).unwrap();
        let n1v4 = by("n1", Family::Ipv4);
        assert_eq!(n1v4.key, nat_key("a", "n1", Family::Ipv4));
        assert_eq!((n1v4.generation.as_str(), n1v4.edge.as_str()), ("g1", "a"));
        assert_eq!(n1v4.target, Some(t("192.168.1.1:53")));
        assert_eq!(
            by("n1", Family::Ipv6).target,
            None,
            "proven under another generation"
        );
        assert_eq!(
            by("n2", Family::Ipv4).target,
            None,
            "not the network's gateway address"
        );
    }

    fn owned(network: &str, family: Family) -> RuleRow {
        RuleRow {
            marker: format!("{network}{}", family.as_str()),
            key: nat_key("a", network, family),
            owner_edge: "a".into(),
            network: network.into(),
            family,
            generation: "g1".into(),
            rule_id: Some("r1".into()),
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
        i.nat_rules = vec![owned("n1", Family::Ipv4), owned("n1", Family::Ipv6)];
        let redirected = |i: &Inputs, m: &Model| -> Vec<String> {
            let on = applied(i, m, a).into_iter().filter(|n| n.redirect);
            on.map(|n| n.network).collect()
        };
        let removed = |i: &Inputs| -> Vec<Family> {
            let rules = requests(i, &m, a).1;
            rules.iter().filter(|r| r.remove).map(|r| r.family).collect()
        };
        assert_eq!(redirected(&i, &m), ["n1", "n2"]);
        assert_eq!(removed(&i), [Family::Ipv6], "its IPv6 DNS is rejected");
        // An additional profile redirects nothing, nor does one that is gone.
        i.bindings[1].additional = true;
        assert_eq!(redirected(&i, &m), ["n1"]);
        assert!(redirected(&i, &Model::default()).is_empty());
        // Bound under another controller: not redirected, its rules kept.
        i.bindings[0].generation = "g0".into();
        assert!(redirected(&i, &m).is_empty() && requests(&i, &m, a).0.is_empty());
        assert!(removed(&i).is_empty());
        // A VPN network has no local ingress: one that became a VPN loses its rules.
        i.bindings[0].generation = "g1".into();
        let snap = i.snapshots.get_mut("a").unwrap();
        Arc::make_mut(&mut snap.inventory).networks[0].purpose = "remote-user-vpn".into();
        assert!(redirected(&i, &m).is_empty());
        assert_eq!(removed(&i), Family::BOTH);
        // No profile any more.
        i.bindings.clear();
        assert_eq!(removed(&i), Family::BOTH);
    }

    /// A policy applies only as confirmed under the edge's controller generation in force.
    /// Confirmed under another generation, or changed since: the edge gets the default one, and the
    /// network's rules stay until it is confirmed again.
    #[test]
    fn a_policy_applies_only_as_confirmed_under_the_controller_in_force() {
        use FwMode::{Monitor, Off};
        use Ipv6Dns::{Redirect, Reject};
        let m = model();
        let a = &m.edges["a"];
        let mut i = inputs(vec![controller("a")]);
        i.nat_rules = vec![owned("n1", Family::Ipv6)];
        let why =
            |i: &Inputs, e: &EdgeDef| suspended(i, e, &e.settings.unifi.networks[0]).unwrap_or_default();
        // Confirmed under the old generation: suspended, the rule kept.
        approve_all(&mut i, &m, "g0");
        assert!(why(&i, a).contains("another controller"));
        assert_eq!(suspended(&i, a, &pol("n2", Reject, Off)), None, "no policy");
        let default = [
            net("n1", true, Reject, Off),
            net("n2", true, Reject, Off),
            net("n3", false, Reject, Off),
        ];
        assert_eq!(applied(&i, &m, a), default);
        let (it, rules) = requests(&i, &m, a);
        assert_eq!((it.len(), rules.len(), rules[0].remove), (2, 1, false));
        // Confirmed again: in force.
        approve_all(&mut i, &m, "g1");
        let confirmed = [
            net("n1", true, Redirect, Off),
            net("n2", true, Reject, Off),
            net("n3", false, Reject, Monitor),
        ];
        assert_eq!(applied(&i, &m, a), confirmed);
        assert_eq!(requests(&i, &m, a).0.len(), 3);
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
        // The policy removed: its IPv6 rule goes.
        let mut m3 = m.clone();
        m3.edges.get_mut("a").unwrap().settings.unifi.networks.remove(0);
        assert!(requests(&i, &m3, &m3.edges["a"]).1[0].remove);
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
            "INSERT INTO unifi_controllers(edge_id, generation, url, api_key_secret, refresh_s, max_age_s, updated_at)
             VALUES ('a', 'g1', 'https://x', 'k', 300, 86400, 't')",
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
        let none = BTreeMap::new();
        let k = nat_key("a", "n1", Family::Ipv4);
        // Another edge's report of a's rule is ignored: a's rules are on a's controller.
        assert!(
            !note_reports(
                &tx,
                "x",
                &none,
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
            note_reports(
                &tx,
                "a",
                &none,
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
        assert!(note_reports(&tx, "a", &none, &one("aaaaaaaaaaaaaaaa", gone), "t3").unwrap());
        assert!(load_rules(&tx).unwrap().is_empty());
        // A stale report doesn't bring it back; nor does an unproven one.
        for (st, g) in [(RuleState::Owned, "g0"), (RuleState::Unproven, "g0")] {
            assert!(
                !note_reports(
                    &tx,
                    "a",
                    &none,
                    &one("aaaaaaaaaaaaaaaa", rule("aaaaaaaaaaaaaaaa", &k, st, g)),
                    "t4"
                )
                .unwrap()
            );
        }
        assert!(load_rules(&tx).unwrap().is_empty());
        // Found on the controller again: back.
        assert!(
            note_reports(
                &tx,
                "a",
                &none,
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
            "INSERT INTO unifi_controllers(edge_id, generation, url, api_key_secret, refresh_s, max_age_s, updated_at)
             VALUES ('x', 'g1', 'https://y', 'k', 300, 86400, 't')",
            [],
        )
        .unwrap();
        let mut foreign = rule("aaaaaaaaaaaaaaaa", &k, RuleState::Removed, "g1");
        foreign.edge = "x".into();
        assert!(!note_reports(&tx, "x", &none, &one("aaaaaaaaaaaaaaaa", foreign), "t6b").unwrap());
        let kept = load_rules(&tx).unwrap();
        assert_eq!(
            (
                kept.len(),
                kept[0].owner_edge.as_str(),
                kept[0].reported_by.as_str()
            ),
            (1, "a", "a")
        );

        // Results: the edge's own, under its controller generation in force only.
        let res = |g: &str| {
            BTreeMap::from([(
                k.clone(),
                NatResult {
                    key: k.clone(),
                    generation: g.into(),
                    state: NatState::Verified,
                    ..Default::default()
                },
            )])
        };
        let of_a = |tx: &Transaction<'_>| -> i64 {
            tx.query_row(
                "SELECT count(*) FROM unifi_nat_results WHERE edge_id = 'a'",
                [],
                |r| r.get(0),
            )
            .unwrap()
        };
        note_reports(&tx, "a", &res("g0"), &BTreeMap::new(), "t8").unwrap();
        assert_eq!(of_a(&tx), 0);
        note_reports(&tx, "a", &res("g1"), &BTreeMap::new(), "t9").unwrap();
        assert_eq!(of_a(&tx), 1);
        // Another edge reporting a's key never replaces a's result: it is kept as x's own.
        note_reports(&tx, "x", &res("g1"), &BTreeMap::new(), "t10").unwrap();
        assert_eq!(of_a(&tx), 1);
        let reports = load_reports(&tx, &[]).unwrap();
        let mut by: Vec<&str> = reports.results.iter().map(|(e, _)| e.as_str()).collect();
        by.sort_unstable();
        assert_eq!(by, ["a", "x"]);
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
            note_reports(
                &tx,
                "a",
                &BTreeMap::new(),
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
        assert!(note_networks(&tx, "a", &report(Some("192.168.1.1:53"), "g1"), "t1").unwrap());
        assert!(
            !note_networks(&tx, "a", &report(None, "g1"), "t2").unwrap(),
            "kept"
        );
        assert_eq!(
            load_targets(&tx).unwrap()[&key].1,
            "192.168.1.1:53".parse().unwrap()
        );
        // Another generation without a target: the old one goes.
        assert!(note_networks(&tx, "a", &report(None, "g2"), "t3").unwrap());
        assert!(load_targets(&tx).unwrap().is_empty());
        assert!(note_networks(&tx, "a", &report(Some("192.168.1.1:5353"), "g2"), "t4").unwrap());
        assert_eq!(load_targets(&tx).unwrap()[&key].0, "g2");
        // No longer redirected, while the network keeps a policy: no target to come back to.
        let mut off = report(None, "g2");
        off[0].redirect = false;
        assert!(note_networks(&tx, "a", &off, "t5").unwrap());
        assert!(load_targets(&tx).unwrap().is_empty());
        assert!(note_networks(&tx, "a", &report(Some("192.168.1.1:53"), "g2"), "t6").unwrap());
        assert!(note_networks(&tx, "a", &[], "t7").unwrap(), "the network is gone");
        assert!(load_targets(&tx).unwrap().is_empty());
    }

    #[test]
    fn overlay_live_status_prefers_fresher_live_report_and_preserves_target_stickiness() {
        let t1 = jiff::Timestamp::from_second(1_700_000_000).unwrap();
        let t2 = jiff::Timestamp::from_second(1_700_000_010).unwrap();
        let t0 = jiff::Timestamp::from_second(1_699_999_990).unwrap();
        let target: SocketAddr = "192.168.1.1:5353".parse().unwrap();

        let persisted = || Reports {
            status: vec![StatusRow {
                edge: "a".into(),
                network: "n1".into(),
                family: Family::Ipv4,
                generation: "g1".into(),
                interface: Some("br0".into()),
                ingress_reason: None,
                dns: DnsState::Missing,
                dns_reason: Some("redirect missing".into()),
                destination: DestinationState::Off,
                destination_reason: None,
                target: Some(target),
                reported_at: crate::util::ts(&t1),
                applied: AppliedNetwork {
                    network: "n1".into(),
                    redirect: true,
                    ipv6: Ipv6Dns::Reject,
                    destination: FwMode::Off,
                },
            }],
            ..Default::default()
        };

        let live_net = |generation: &str, dns: DnsState, target: Option<SocketAddr>| NetworkStatus {
            network: "n1".into(),
            generation: generation.into(),
            redirect: true,
            ipv6: Ipv6Dns::Reject,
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

        // Older or equal live heartbeat never overwrites persisted status.
        let mut reports = persisted();
        overlay_live_status(&mut reports, "a", &[live_net("g1", DnsState::Redirect, None)], t0);
        assert_eq!(reports.status[0].dns, DnsState::Missing);
        overlay_live_status(&mut reports, "a", &[live_net("g1", DnsState::Redirect, None)], t1);
        assert_eq!(reports.status[0].dns, DnsState::Missing);

        // Newer live heartbeat replaces status and carries forward sticky target under same generation.
        overlay_live_status(&mut reports, "a", &[live_net("g1", DnsState::Redirect, None)], t2);
        assert_eq!(reports.status.len(), 1);
        assert_eq!(reports.status[0].dns, DnsState::Redirect);
        assert_eq!(reports.status[0].target, Some(target));
        assert_eq!(reports.status[0].reported_at, crate::util::ts(&t2));

        // Generation change drops sticky target.
        let mut reports = persisted();
        overlay_live_status(&mut reports, "a", &[live_net("g2", DnsState::Redirect, None)], t2);
        assert_eq!(reports.status[0].generation, "g2");
        assert_eq!(reports.status[0].target, None);

        // Empty live report clears the edge's statuses when newer.
        let mut reports = persisted();
        overlay_live_status(&mut reports, "a", &[], t2);
        assert!(reports.status.is_empty());
    }
}
