//! UniFi network DNS redirection on core (#729): the designated edge's port-53 NAT intents,
//! every NAT rule Picket created, and what edges report back.
//!
//! - **Confirmation** ([`suspended`]): a network policy applies only as an operator confirmed
//!   it through `PUT unifi/network-policies`, for the edge's site and under the controller
//!   generation in force (`unifi_network_approvals`). A new controller generation, another site,
//!   or a change of the policy saved any other way (an edge save, the edge's settings) suspends
//!   it: the edge gets it off ([`in_force`]), and no intent asks the designated edge for its
//!   rules, which stay as they are, wanted ([`wanted_keys`]), until it is confirmed again.
//! - **Intents** ([`intents`]): every integrated edge's network whose policy in force checks or
//!   manages its redirect gets one per redirected family, keyed by edge, site, network and family
//!   ([`picket_api::unifi_nat::nat_key`]) and made under the controller generation in force,
//!   listed in the designated edge's manifest only. Their target is the listener the integrated
//!   edge last proved answering for that network and family ([`note_networks`]), never one core
//!   works out from the config, and only when that report was made under the generation in
//!   force and names one of the network's gateway addresses in the site's latest read: a new
//!   listener is used only once the edge proves it, a target from another controller or an
//!   address the network no longer has is never used, and an edge that stops reporting keeps its
//!   last target, so the redirect stays and its queries fail closed.
//! - **Rules** (`unifi_nat_rules`): each rule Picket created, by the random marker its
//!   description carries, as the edges report them ([`note_reports`]). Listed to the designated
//!   edge whichever edge created them; one no intent wants is marked for removal, and the edge
//!   removes it only once it proves the rule Picket's. A rule is forgotten only when the
//!   designated edge reads it back as gone, or a person dismisses one Picket can't prove gone
//!   ([`dismiss`]); either leaves a tombstone, so no older report brings it back unless the
//!   controller shows it again.
//! - **Reports**: each integrated edge's `unifi_networks` (`unifi_network_status`) and the
//!   designated edge's `applied.controller_nat` (`unifi_nat_results`), kept only under the
//!   generation they were made in.
//! - **Policies** ([`rows`]): what `GET unifi/network-policies` lists: every integrated edge's
//!   networks with their policy, status and NAT results, and every rule still to clean up.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};

use picket_api::unifi::ControllerError;
use picket_api::unifi_nat::{
    DestinationState, DnsState, Family, FamilyStatus, MAX_NAT_INTENTS, MAX_NAT_RULES, NatIntent, NatResult,
    NatRule, NatState, NetworkPolicy, NetworkStatus, RedirectMode, RuleState, nat_key,
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};

use super::Inputs;
use crate::config::Model;
use crate::config::model::EdgeDef;

/// The targets integrated edges reported: (edge, network, family) → (generation, listener).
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
// Intents and rules for the designated edge

/// The network's gateway addresses in `inputs`' snapshot of `site`.
fn gateways(inputs: &Inputs, site: &str, network: &str) -> Vec<IpAddr> {
    inputs
        .snapshots
        .get(site)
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
    site: &str,
    network: &str,
    family: Family,
    generation: &str,
) -> Option<SocketAddr> {
    let (g, t) = inputs
        .nat_targets
        .get(&(edge.to_owned(), network.to_owned(), family))?;
    (g == generation && gateways(inputs, site, network).contains(&t.ip().to_canonical())).then_some(*t)
}

// ---------------------------------------------------------------------------------------------
// Confirmation

/// A policy an operator confirmed (`unifi_network_approvals`), by (edge, network).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approval {
    pub site: String,
    pub generation: String,
    pub policy: NetworkPolicy,
}

pub type Approvals = BTreeMap<(String, String), Approval>;

pub fn load_approvals(c: &Connection) -> rusqlite::Result<Approvals> {
    approvals(c, None)
}

fn approvals(c: &Connection, edge: Option<&str>) -> rusqlite::Result<Approvals> {
    let mut st = c.prepare(
        "SELECT edge_id, network_id, site_id, generation, redirect, ipv6, destination FROM unifi_network_approvals
        WHERE ?1 IS NULL OR edge_id = ?1",
    )?;
    let rows = st.query_map([edge], |r| {
        let network: String = r.get(1)?;
        Ok((
            (r.get::<_, String>(0)?, network.clone()),
            Approval {
                site: r.get(2)?,
                generation: r.get(3)?,
                policy: NetworkPolicy {
                    network,
                    redirect: parse(&r.get::<_, String>(4)?),
                    ipv6: parse(&r.get::<_, String>(5)?),
                    destination: parse(&r.get::<_, String>(6)?),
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
        if super::edge_site(def) == Some(approval.site.as_str())
            && def.settings.unifi.networks.contains(&approval.policy)
        {
            continue;
        }
        tx.execute(
            "DELETE FROM unifi_network_approvals WHERE edge_id = ?1 AND network_id = ?2",
            params![edge, network],
        )?;
    }
    Ok(())
}

/// An operator confirmed `policy` on `edge` for `site` under `generation`; a policy with every
/// field off is no policy, and forgets the confirmation.
pub fn approve(
    tx: &Transaction<'_>,
    edge: &str,
    site: &str,
    generation: &str,
    policy: &NetworkPolicy,
    now: &str,
) -> rusqlite::Result<()> {
    if is_off(policy) {
        tx.execute(
            "DELETE FROM unifi_network_approvals WHERE edge_id = ?1 AND network_id = ?2",
            params![edge, policy.network],
        )?;
        return Ok(());
    }
    tx.execute(
        "INSERT OR REPLACE INTO unifi_network_approvals(edge_id, network_id, site_id, generation, redirect, ipv6,
             destination, approved_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            edge,
            policy.network,
            site,
            generation,
            text(&policy.redirect),
            text(&policy.ipv6),
            text(&policy.destination),
            now
        ],
    )?;
    Ok(())
}

/// Whether interception and destination access are both off.
pub fn is_off(p: &NetworkPolicy) -> bool {
    // The IPv6 choice is inactive when there is no DNS redirect.
    p.redirect == RedirectMode::Off && p.destination == picket_api::edge_config::FwMode::Off
}

/// Why `def`'s policy `p` doesn't apply now, if it doesn't: it applies only as an operator
/// confirmed it, for the edge's site, under the controller generation in force.
pub fn suspended(inputs: &Inputs, def: &EdgeDef, p: &NetworkPolicy) -> Option<&'static str> {
    if is_off(p) {
        return None;
    }
    let Some(c) = inputs.controller.as_ref() else {
        return Some("no UniFi controller is set: the policy is suspended");
    };
    let Some(a) = inputs.approvals.get(&(def.id.clone(), p.network.clone())) else {
        return Some("not confirmed: confirm it (PUT unifi/network-policies) for it to apply");
    };
    if a.generation != c.generation {
        Some("confirmed under another controller: suspended until it is confirmed again")
    } else if super::edge_site(def) != Some(a.site.as_str()) {
        Some("confirmed for another site: suspended until it is confirmed again")
    } else if a.policy != *p {
        Some("changed since it was confirmed: suspended until it is confirmed again")
    } else {
        None
    }
}

/// `def`'s policies as the edge applies them: each suspended one with every field off.
pub fn in_force(inputs: &Inputs, def: &EdgeDef) -> Vec<NetworkPolicy> {
    def.settings
        .unifi
        .networks
        .iter()
        .map(|p| match suspended(inputs, def, p) {
            None => p.clone(),
            Some(_) => NetworkPolicy {
                network: p.network.clone(),
                ..Default::default()
            },
        })
        .collect()
}

/// The networks of `def`'s policies that are suspended ([`suspended`]).
pub fn suspended_networks(inputs: &Inputs, def: &EdgeDef) -> BTreeSet<String> {
    def.settings
        .unifi
        .networks
        .iter()
        .filter(|p| suspended(inputs, def, p).is_some())
        .map(|p| p.network.clone())
        .collect()
}

/// The listener edge may differ from the controller edge. Keep its old ports
/// until every managed redirect is either covered by a current check or gone.
pub fn cleanup_pending(inputs: &Inputs, def: &EdgeDef) -> bool {
    let site = super::edge_site(def);
    let policies = in_force(inputs, def);
    inputs.nat_rules.iter().any(|r| {
        r.owner_edge == def.id
            && r.live()
            && !(site == Some(r.site.as_str())
                && policies.iter().any(|p| {
                    p.network == r.network
                        && p.redirect != RedirectMode::Off
                        && p.redirected().contains(&r.family)
                }))
    })
}

/// The keys whose rules are wanted: every intent's, and both families' of every suspended
/// policy, including its existing rules on a previous site.
pub fn wanted_keys(inputs: &Inputs, model: &Model) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = intents(inputs, model).into_iter().map(|i| i.key).collect();
    for e in model.edges.values() {
        let Some(site) = super::edge_site(e) else { continue };
        for p in e
            .settings
            .unifi
            .networks
            .iter()
            .filter(|p| suspended(inputs, e, p).is_some())
        {
            out.extend(Family::BOTH.iter().map(|f| nat_key(&e.id, site, &p.network, *f)));
            out.extend(
                inputs
                    .nat_rules
                    .iter()
                    .filter(|r| r.owner_edge == e.id && r.network == p.network)
                    .map(|r| r.key.clone()),
            );
        }
    }
    out
}

/// How many NAT intents a model asks for: every redirected family of every integrated edge's
/// policies (what `config::validate` bounds by [`MAX_NAT_INTENTS`]).
pub fn intent_count(model: &Model) -> usize {
    model
        .edges
        .values()
        .filter(|e| super::edge_site(e).is_some())
        .flat_map(|e| e.settings.unifi.networks.iter())
        .filter(|p| p.redirect != RedirectMode::Off)
        .map(|p| p.redirected().len())
        .sum()
}

/// Every NAT intent of the controller in force, sorted by key.
pub fn intents(inputs: &Inputs, model: &Model) -> Vec<NatIntent> {
    let Some(c) = inputs.controller.as_ref() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in model.edges.values() {
        let Some(site) = super::edge_site(e) else { continue };
        for p in in_force(inputs, e)
            .iter()
            .filter(|p| p.redirect != RedirectMode::Off)
        {
            for f in p.redirected() {
                out.push(NatIntent {
                    key: nat_key(&e.id, site, &p.network, *f),
                    generation: c.generation.clone(),
                    edge: e.id.clone(),
                    site: site.to_owned(),
                    network: p.network.clone(),
                    family: *f,
                    mode: p.redirect,
                    target: target(inputs, &e.id, site, &p.network, *f, &c.generation),
                });
            }
        }
    }
    out.sort_by(|a, b| a.key.cmp(&b.key));
    if out.len() > MAX_NAT_INTENTS {
        // The config check refuses this; a missing intent removes nothing on the edge.
        tracing::warn!(
            intents = out.len(),
            "more port-53 NAT intents than a manifest carries"
        );
        out.truncate(MAX_NAT_INTENTS);
    }
    out
}

/// The designated edge `def`'s NAT requests: the intents, and every rule Picket created that
/// isn't gone, those no intent or suspended policy wants ([`wanted_keys`]) marked `remove`.
/// Nothing for any other edge.
pub fn requests(inputs: &Inputs, model: &Model, def: &EdgeDef) -> (Vec<NatIntent>, Vec<NatRule>) {
    if inputs.controller.as_ref().is_none_or(|c| c.edge != def.id) {
        return (Vec::new(), Vec::new());
    }
    let intents = intents(inputs, model);
    let keys = wanted_keys(inputs, model);
    let mut rules: Vec<NatRule> = inputs
        .nat_rules
        .iter()
        .filter(|r| r.live())
        .map(|r| NatRule {
            marker: r.marker.clone(),
            key: r.key.clone(),
            generation: r.generation.clone(),
            edge: r.owner_edge.clone(),
            site: r.site.clone(),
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
    pub site: String,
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

const RULE_COLUMNS: &str =
    "marker, intent_key, owner_edge, site_id, network_id, family, generation, rule_id, state,
    error_code, error_detail, reported_by, updated_at";

fn rule_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RuleRow> {
    let code: Option<String> = r.get(9)?;
    Ok(RuleRow {
        marker: r.get(0)?,
        key: r.get(1)?,
        owner_edge: r.get(2)?,
        site: r.get(3)?,
        network: r.get(4)?,
        family: Family::parse(&r.get::<_, String>(5)?).unwrap_or_default(),
        generation: r.get(6)?,
        rule_id: r.get(7)?,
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

fn rule(c: &Connection, marker: &str) -> rusqlite::Result<Option<RuleRow>> {
    c.query_row(
        &format!("SELECT {RULE_COLUMNS} FROM unifi_nat_rules WHERE marker = ?1"),
        [marker],
        rule_row,
    )
    .optional()
}

/// Stores what `edge` reported of the NAT work: the designated edge's results under the
/// generation in force, and the rules any edge found or holds. Only the designated edge's report
/// changes or ends a rule core knows; another edge's (a former designated edge reporting the
/// creates it held) only adds one core never heard of. A tombstone comes back only when the
/// designated edge finds the rule on the controller again. Returns whether the rules' identity
/// changed (the designated edge's manifest follows).
pub fn note_reports(
    tx: &Transaction<'_>,
    edge: &str,
    results: &BTreeMap<String, NatResult>,
    rules: &BTreeMap<String, NatRule>,
    now: &str,
) -> rusqlite::Result<bool> {
    let c = super::store::controller(tx)?;
    let designated = c.as_ref().filter(|c| c.edge == edge);
    if let Some(c) = designated {
        tx.execute(
            "DELETE FROM unifi_nat_results WHERE edge_id = ?1 OR generation != ?2",
            params![edge, c.generation],
        )?;
        for (k, r) in results
            .iter()
            .filter(|(k, r)| r.generation == c.generation && **k == r.key)
        {
            tx.execute(
                "INSERT OR REPLACE INTO unifi_nat_results(intent_key, edge_id, generation, family, state, rule_id,
                     marker, matched, conflicts, drift, error_code, error_detail, checked_at, reported_at, target)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                params![
                    k,
                    edge,
                    r.generation,
                    r.family.as_str(),
                    text(&r.state),
                    r.rule_id,
                    r.marker,
                    r.matched,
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
    for (m, r) in rules.iter().filter(|(m, r)| **m == r.marker) {
        let before = rule(tx, m)?;
        let write = match (&before, designated.is_some()) {
            (None, _) => r.state != RuleState::Removed,
            (Some(_), false) => false,
            (Some(b), true) if !b.live() => {
                r.state == RuleState::Owned && designated.is_some_and(|ctl| ctl.generation == r.generation)
            }
            (Some(_), true) => true,
        };
        if !write {
            continue;
        }
        changed |= before
            .as_ref()
            .is_none_or(|b| !b.live() || b.rule_id != r.rule_id || b.generation != r.generation)
            || r.state == RuleState::Removed;
        tx.execute(
            "INSERT INTO unifi_nat_rules(marker, intent_key, owner_edge, site_id, network_id, family, generation,
                 rule_id, state, error_code, error_detail, reported_by, first_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?13)
             ON CONFLICT(marker) DO UPDATE SET generation = excluded.generation,
                 rule_id = COALESCE(excluded.rule_id, unifi_nat_rules.rule_id), state = excluded.state,
                 error_code = excluded.error_code, error_detail = excluded.error_detail,
                 reported_by = excluded.reported_by, updated_at = excluded.updated_at",
            params![
                m,
                r.key,
                r.edge,
                r.site,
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
/// and removes it itself (or, with writes off or a read-only key, waits until it may).
pub enum DismissError {
    NotFound,
    StillOwned,
}

/// A person dismisses a rule Picket can't prove gone: it becomes a tombstone. Only a rule not
/// proven Picket's under the generation in force: one released, unproven, of another
/// generation, or with no controller at all.
pub fn dismiss(
    tx: &Transaction<'_>,
    marker: &str,
    now: &str,
) -> rusqlite::Result<Result<RuleRow, DismissError>> {
    let Some(r) = rule(tx, marker)?.filter(RuleRow::live) else {
        return Ok(Err(DismissError::NotFound));
    };
    let generation = super::store::generation(tx)?;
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
// The integrated edges' reports

/// Stores what `edge` reported of its networks. Returns whether a target changed: the
/// designated edge's intents then change too.
pub fn note_networks(
    tx: &Transaction<'_>,
    edge: &str,
    networks: &[NetworkStatus],
    now: &str,
) -> rusqlite::Result<bool> {
    let before = load_targets(tx)?;
    // Networks the edge no longer reports go, targets included: their policy is gone.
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
        for f in &n.families {
            // A report under another generation than the stored target's drops that target:
            // a target is only ever used under the generation it was proven in.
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
                     target = CASE WHEN excluded.generation = unifi_network_status.generation
                         THEN COALESCE(excluded.target, unifi_network_status.target) ELSE excluded.target END,
                     target_at = CASE WHEN excluded.generation = unifi_network_status.generation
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
                    text(&n.redirect),
                    text(&n.ipv6),
                    text(&n.destination),
                ],
            )?;
        }
    }
    Ok(load_targets(tx)? != before)
}

/// The designated edge, if a controller is set.
pub fn designated(c: &Connection) -> rusqlite::Result<Option<String>> {
    Ok(super::store::controller(c)?.map(|c| c.edge))
}

/// An edge is deleted: its reports go. The rules Picket created for its networks stay until the
/// designated edge removes them (no intent wants them any more).
pub fn forget_edge(tx: &Transaction<'_>, edge: &str) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM unifi_network_status WHERE edge_id = ?1", [edge])?;
    tx.execute("DELETE FROM unifi_network_approvals WHERE edge_id = ?1", [edge])?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// `GET unifi/network-policies`

/// One integrated edge's network, or a network with a rule still to clean up.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, schemars::JsonSchema)]
pub struct PolicyRow {
    /// The integrated edge (for a cleanup row, the edge the rule was made for, which may be
    /// gone).
    pub edge: String,
    pub site: String,
    /// The network's controller id.
    pub network: String,
    /// Its name in the site's latest read; none when the read doesn't have it.
    pub name: Option<String>,
    /// The policy set (every field off when none is set).
    pub policy: NetworkPolicy,
    /// Why the policy doesn't apply now, when it doesn't: it wasn't confirmed through
    /// `PUT unifi/network-policies` as it is, for the edge's site, under the controller
    /// generation in force. The edge applies it off and Picket's rules stay as they are until
    /// a `PUT` of the policy confirms it again.
    pub suspended: Option<String>,
    /// What the edge last reported of it under the controller generation in force, while that
    /// report is of the policy as it applies now (`policy`, or every field off while
    /// suspended); none before then, or when its report is of another generation.
    pub status: Option<NetworkStatus>,
    /// When that report arrived.
    pub status_at: Option<String>,
    /// Per family, the designated edge's result for the intent under the generation in force;
    /// and one `cleanup_pending` result per rule Picket created that is still to be removed, or
    /// can't be proven gone (`marker` dismisses it).
    pub nat: Vec<NatResult>,
    /// The controller generation in force (a `PUT` must name it); none without a controller.
    pub generation: Option<String>,
    /// Whether `PUT unifi/network-policies` takes a change of it.
    pub editable: bool,
    /// The saved policy can only be removed because the network is missing, disabled or routed.
    pub off_only: bool,
    /// Whether `redirect: manage` is possible: writes on, a key that may write and a NAT rule
    /// endpoint the latest read found.
    pub can_manage: bool,
    /// Why it isn't editable, or what it can't do, when so.
    pub reason: Option<String>,
}

/// What [`rows`] reads besides the model and the inputs.
#[derive(Clone, Debug, Default)]
pub struct Reports {
    pub status: Vec<StatusRow>,
    pub results: Vec<(String, NatResult)>,
    pub rules: Vec<RuleRow>,
    /// Per site, the capabilities of the read its snapshot rests on.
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
    /// The policy the edge reported under: redirect, IPv6 DNS and destination access.
    pub policy: (
        RedirectMode,
        picket_api::unifi_nat::Ipv6Dns,
        picket_api::edge_config::FwMode,
    ),
}

/// Loads [`Reports`].
pub fn load_reports(c: &Connection, sites: &[String]) -> rusqlite::Result<Reports> {
    let mut st = c.prepare(
        "SELECT edge_id, network_id, family, generation, interface, ingress_reason, dns_state, dns_reason,
            destination_state, destination_reason, target, reported_at, redirect, ipv6, destination
         FROM unifi_network_status ORDER BY edge_id, network_id, family",
    )?;
    let status = st
        .query_map([], |r| {
            Ok(StatusRow {
                edge: r.get(0)?,
                network: r.get(1)?,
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
                policy: (
                    parse(&r.get::<_, String>(12)?),
                    parse(&r.get::<_, String>(13)?),
                    parse(&r.get::<_, String>(14)?),
                ),
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut st = c.prepare(
        "SELECT intent_key, generation, family, state, rule_id, marker, matched, conflicts, drift, error_code,
            error_detail, checked_at, target
         FROM unifi_nat_results ORDER BY intent_key",
    )?;
    let results = st
        .query_map([], |r| {
            let code: Option<String> = r.get(9)?;
            let key: String = r.get(0)?;
            Ok((
                key.clone(),
                NatResult {
                    key,
                    generation: r.get(1)?,
                    family: Family::parse(&r.get::<_, String>(2)?).unwrap_or_default(),
                    state: parse(&r.get::<_, String>(3)?),
                    rule_id: r.get(4)?,
                    marker: r.get(5)?,
                    matched: r.get(6)?,
                    conflicts: r
                        .get::<_, String>(7)?
                        .split_whitespace()
                        .map(str::to_owned)
                        .collect(),
                    drift: r.get(8)?,
                    error: code.map(|code| ControllerError {
                        code,
                        detail: r.get::<_, Option<String>>(10).ok().flatten().unwrap_or_default(),
                    }),
                    at: r.get(11)?,
                    target: r.get::<_, Option<String>>(12)?.and_then(|t| t.parse().ok()),
                },
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut capabilities = BTreeMap::new();
    for s in sites {
        if let Some(c) = super::store::site_capabilities(c, s)? {
            capabilities.insert(s.clone(), c);
        }
    }
    Ok(Reports {
        status,
        results,
        rules: load_rules(c)?,
        capabilities,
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
            "no policy wants it any more: the designated edge removes it",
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

/// Whether a rule row needs a person or the designated edge to act on it: no intent wants it,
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

/// Whether the edge, site and network can take a policy, and the reason when not.
struct Fit {
    off_only: bool,
    editable: bool,
    can_manage: bool,
    reason: Option<String>,
}

fn fit(
    inputs: &Inputs,
    reports: &Reports,
    site: &str,
    network: Option<&picket_api::unifi::Network>,
    has_policy: bool,
) -> Fit {
    let no = |r: &str| Fit {
        editable: false,
        off_only: false,
        can_manage: false,
        reason: Some(r.to_owned()),
    };
    let Some(c) = inputs.controller.as_ref() else {
        return no("no UniFi controller is set");
    };
    if !inputs.snapshots.contains_key(site) {
        return no("no complete read of the site yet");
    }
    let Some(n) = network else {
        return Fit {
            editable: true,
            off_only: true,
            can_manage: false,
            reason: Some(
                "the network isn't in the site's latest read: its policy can only be turned off".into(),
            ),
        };
    };
    let off_only = |r: &str| Fit {
        editable: has_policy,
        off_only: has_policy,
        can_manage: false,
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
    let caps = reports.capabilities.get(site);
    let why_not = if !c.writes {
        Some("Manage needs controller writes on")
    } else if caps.is_none_or(|k| k.role != picket_api::unifi::Role::Admin) {
        Some("Manage needs an API key whose role may write")
    } else if caps.is_none_or(|k| !k.nat) {
        Some("Manage needs a NAT rule endpoint, and the latest read found none")
    } else {
        None
    };
    Fit {
        editable: true,
        off_only: false,
        can_manage: why_not.is_none(),
        reason: why_not.map(str::to_owned),
    }
}

/// The rows of `GET unifi/network-policies` (one edge's with `edge`).
pub fn rows(inputs: &Inputs, model: &Model, reports: &Reports, edge: Option<&str>) -> Vec<PolicyRow> {
    let generation = inputs.controller.as_ref().map(|c| c.generation.clone());
    // Results of the intents in force only; rules wanted by those or by a suspended policy.
    let targets: BTreeMap<_, _> = intents(inputs, model)
        .into_iter()
        .map(|i| (i.key, i.target))
        .collect();
    let keys = wanted_keys(inputs, model);
    let results: BTreeMap<&str, &NatResult> = reports
        .results
        .iter()
        .filter(|(key, r)| Some(&r.generation) == generation.as_ref() && targets.get(key) == Some(&r.target))
        .map(|(k, r)| (k.as_str(), r))
        .collect();
    let primary: BTreeMap<String, String> = results
        .iter()
        .filter_map(|(k, r)| r.rule_id.clone().map(|id| ((*k).to_owned(), id)))
        .collect();
    let mut out: Vec<PolicyRow> = Vec::new();
    let mut seen: BTreeSet<(String, String, String)> = BTreeSet::new();
    for e in model.edges.values().filter(|e| edge.is_none_or(|x| x == e.id)) {
        let Some(site) = super::edge_site(e) else { continue };
        let snap = inputs.snapshots.get(site);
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
            let f = fit(inputs, reports, site, n, !is_off(&policy));
            let suspended = suspended(inputs, e, &policy);
            let applied = if suspended.is_some() {
                NetworkPolicy {
                    network: id.clone(),
                    ..Default::default()
                }
            } else {
                policy.clone()
            };
            // Only a report of the policy as it applies now: an older one proves nothing of it.
            let status_rows: Vec<&StatusRow> = reports
                .status
                .iter()
                .filter(|s| s.edge == e.id && s.network == id && Some(&s.generation) == generation.as_ref())
                .collect();
            let current = !status_rows.is_empty()
                && status_rows
                    .iter()
                    .all(|s| s.policy == (applied.redirect, applied.ipv6, applied.destination));
            let status = current.then(|| NetworkStatus {
                network: id.clone(),
                generation: status_rows[0].generation.clone(),
                redirect: applied.redirect,
                ipv6: applied.ipv6,
                destination: applied.destination,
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
                .map(|f| nat_key(&e.id, site, &id, *f))
                .filter(|k| targets.contains_key(k))
                .filter_map(|k| results.get(k.as_str()).map(|r| (*r).clone()))
                .collect();
            nat.extend(
                reports
                    .rules
                    .iter()
                    .filter(|r| r.owner_edge == e.id && r.site == site && r.network == id)
                    .filter(|r| outstanding(r, &keys, &primary))
                    .map(|r| cleanup(r, keys.contains(&r.key), generation.as_deref())),
            );
            seen.insert((e.id.clone(), site.to_owned(), id.clone()));
            out.push(PolicyRow {
                edge: e.id.clone(),
                site: site.to_owned(),
                network: id,
                name: n.map(|n| n.name.clone()),
                policy,
                suspended: suspended.map(str::to_owned),
                status,
                status_at,
                nat,
                generation: generation.clone(),
                editable: f.editable,
                off_only: f.off_only,
                can_manage: f.can_manage,
                reason: f.reason,
            });
        }
    }
    // Rules left over from an edge, site or network no policy row shows: an edge deleted or
    // moved to another site, a network gone from the read.
    let mut left: BTreeMap<(String, String, String), Vec<NatResult>> = BTreeMap::new();
    for r in reports
        .rules
        .iter()
        .filter(|r| edge.is_none_or(|x| x == r.owner_edge))
        .filter(|r| !seen.contains(&(r.owner_edge.clone(), r.site.clone(), r.network.clone())))
        .filter(|r| outstanding(r, &keys, &primary))
    {
        left.entry((r.owner_edge.clone(), r.site.clone(), r.network.clone()))
            .or_default()
            .push(cleanup(r, keys.contains(&r.key), generation.as_deref()));
    }
    for ((e, site, network), nat) in left {
        let name = inputs
            .snapshots
            .get(&site)
            .and_then(|s| s.inventory.networks.iter().find(|n| n.id == network))
            .map(|n| n.name.clone());
        out.push(PolicyRow {
            edge: e,
            site,
            network: network.clone(),
            name,
            policy: NetworkPolicy {
                network,
                ..Default::default()
            },
            suspended: None,
            status: None,
            status_at: None,
            nat,
            generation: generation.clone(),
            editable: false,
            off_only: false,
            can_manage: false,
            reason: Some(
                "outstanding cleanup: no integrated edge serves this network now; the designated edge removes the rules it can prove Picket's, and the rest need removing in UniFi and dismissing".into(),
            ),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::Controller;
    use super::*;
    use picket_api::unifi::{Network, SiteInventory};
    use picket_api::unifi_nat::Ipv6Dns;
    use std::sync::Arc;

    fn edge(id: &str, site: Option<&str>, policies: Vec<NetworkPolicy>) -> EdgeDef {
        let mut e = EdgeDef {
            id: id.into(),
            ..Default::default()
        };
        e.settings.unifi.site = site.map(str::to_owned);
        e.settings.unifi.networks = policies;
        e
    }

    fn pol(n: &str, redirect: RedirectMode, ipv6: Ipv6Dns) -> NetworkPolicy {
        NetworkPolicy {
            network: n.into(),
            redirect,
            ipv6,
            ..Default::default()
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
            writes: true,
            refresh_s: 300,
            max_age_s: 86_400,
            updated_at: String::new(),
        }
    }

    fn inputs(c: Option<Controller>) -> Inputs {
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
        let mut i = Inputs {
            controller: c,
            ..Default::default()
        };
        i.snapshots.insert(
            "s1".into(),
            super::super::Snapshot {
                site: "s1".into(),
                read_id: "r1".into(),
                observed_at: jiff::Timestamp::now(),
                adoption: true,
                max_age_s: 86_400,
                inventory: Arc::new(inv),
            },
        );
        i
    }

    fn model() -> Model {
        let mut m = Model::default();
        for e in [
            edge("d", None, vec![]),
            edge(
                "a",
                Some("s1"),
                vec![
                    pol("n1", RedirectMode::Manage, Ipv6Dns::Redirect),
                    pol("n2", RedirectMode::Check, Ipv6Dns::Reject),
                    pol("n3", RedirectMode::Off, Ipv6Dns::Redirect),
                ],
            ),
            edge("b", None, vec![pol("n9", RedirectMode::Manage, Ipv6Dns::Reject)]),
        ] {
            m.edges.insert(e.id.clone(), e);
        }
        m
    }

    /// Every integrated edge's policies of `m` confirmed for their site under `generation`.
    fn approve_all(i: &mut Inputs, m: &Model, generation: &str) {
        for e in m.edges.values() {
            let Some(site) = super::super::edge_site(e) else {
                continue;
            };
            for p in &e.settings.unifi.networks {
                i.approvals.insert(
                    (e.id.clone(), p.network.clone()),
                    Approval {
                        site: site.into(),
                        generation: generation.into(),
                        policy: p.clone(),
                    },
                );
            }
        }
    }

    #[test]
    fn only_the_designated_edge_gets_intents_with_proven_targets_of_its_generation() {
        let m = model();
        let mut i = inputs(Some(controller("d")));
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
        assert_eq!(requests(&i, &m, &m.edges["a"]), (vec![], vec![]));
        assert_eq!(requests(&inputs(None), &m, &m.edges["d"]), (vec![], vec![]));
        let (it, _) = requests(&i, &m, &m.edges["d"]);
        // n1 both families, n2 IPv4 only; n3 off and the standalone edge's policy are skipped.
        assert_eq!(it.len(), 3);
        assert_eq!(intent_count(&m), 3);
        let by = |n: &str, f: Family| it.iter().find(|x| x.network == n && x.family == f).unwrap();
        let n1v4 = by("n1", Family::Ipv4);
        assert_eq!(n1v4.key, nat_key("a", "s1", "n1", Family::Ipv4));
        assert_eq!((n1v4.generation.as_str(), n1v4.edge.as_str()), ("g1", "a"));
        assert_eq!(n1v4.target, Some(t("192.168.1.1:53")));
        assert_eq!(n1v4.site, "s1");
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
        assert_eq!(by("n2", Family::Ipv4).mode, RedirectMode::Check);
    }

    /// A policy applies only as confirmed for the edge's site under the generation in force.
    /// Confirmed under another generation, for another site, or changed since: the edge gets it
    /// off, no intent asks for it, and its rules stay wanted (nothing is removed) until it is
    /// confirmed again.
    #[test]
    fn a_policy_applies_only_as_confirmed_under_the_controller_in_force() {
        let mut m = model();
        // An inactive IPv6 choice needs no approval. A destination-only policy does.
        let third = &mut m.edges.get_mut("a").unwrap().settings.unifi.networks[2];
        assert!(is_off(third));
        third.destination = picket_api::edge_config::FwMode::Monitor;
        assert!(!is_off(third));
        let mut i = inputs(Some(controller("d")));
        let k = nat_key("a", "s1", "n1", Family::Ipv4);
        i.nat_rules.push(RuleRow {
            marker: "aaaaaaaaaaaaaaaa".into(),
            key: k.clone(),
            owner_edge: "a".into(),
            site: "s1".into(),
            network: "n1".into(),
            family: Family::Ipv4,
            generation: "g0".into(),
            rule_id: Some("r1".into()),
            state: text(&RuleState::Owned),
            error: None,
            reported_by: "d".into(),
            updated_at: "t".into(),
        });
        let a = &m.edges["a"];
        let off = |n: &str| NetworkPolicy {
            network: n.into(),
            ..Default::default()
        };
        // Confirmed under the old generation: everything suspended, the rule kept.
        approve_all(&mut i, &m, "g0");
        assert!(
            suspended(&i, a, &a.settings.unifi.networks[0])
                .unwrap()
                .contains("another controller")
        );
        assert_eq!(suspended(&i, a, &off("n3")), None, "every field off is no policy");
        assert_eq!(in_force(&i, a), vec![off("n1"), off("n2"), off("n3")]);
        assert_eq!(
            suspended_networks(&i, a),
            BTreeSet::from(["n1".to_owned(), "n2".to_owned(), "n3".to_owned()])
        );
        let (it, rules) = requests(&i, &m, &m.edges["d"]);
        assert!(it.is_empty());
        assert_eq!(
            (rules.len(), rules[0].remove),
            (1, false),
            "suspended, not removed"
        );
        // Confirmed again: in force.
        approve_all(&mut i, &m, "g1");
        assert_eq!(in_force(&i, a), a.settings.unifi.networks);
        assert_eq!(requests(&i, &m, &m.edges["d"]).0.len(), 3);
        // Changed since (an edge save): that one alone is suspended.
        let mut m2 = m.clone();
        m2.edges.get_mut("a").unwrap().settings.unifi.networks[1].redirect = RedirectMode::Manage;
        let a2 = &m2.edges["a"];
        assert!(
            suspended(&i, a2, &a2.settings.unifi.networks[1])
                .unwrap()
                .contains("changed")
        );
        assert_eq!(requests(&i, &m2, &m2.edges["d"]).0.len(), 2);
        // Another site: suspended.
        m2.edges.get_mut("a").unwrap().settings.unifi.site = Some("s2".into());
        let a2 = &m2.edges["a"];
        assert!(
            suspended(&i, a2, &a2.settings.unifi.networks[0])
                .unwrap()
                .contains("another site")
        );
        // No confirmation at all, or no controller.
        i.approvals.clear();
        assert!(
            suspended(&i, a, &a.settings.unifi.networks[0])
                .unwrap()
                .contains("not confirmed")
        );
        assert!(suspended(&inputs(None), a, &a.settings.unifi.networks[0]).is_some());
        // Turned off: no longer wanted, removed.
        let mut m3 = m.clone();
        m3.edges.get_mut("a").unwrap().settings.unifi.networks.remove(0);
        approve_all(&mut i, &m3, "g1");
        assert!(requests(&i, &m3, &m3.edges["d"]).1[0].remove);
    }

    fn rule(marker: &str, key: &str, state: RuleState, generation: &str) -> NatRule {
        NatRule {
            marker: marker.into(),
            key: key.into(),
            generation: generation.into(),
            edge: "a".into(),
            site: "s1".into(),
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
            "INSERT INTO unifi_controller(id, generation, edge_id, url, api_key_secret, writes, refresh_s, max_age_s, updated_at)
             VALUES (1, 'g1', 'd', 'https://x', 'k', 1, 300, 86400, 't')",
            [],
        )
        .unwrap();
        c
    }

    #[test]
    fn only_the_designated_edge_changes_or_ends_a_rule_and_tombstones_stay() {
        let mut c = db();
        let tx = c.transaction().unwrap();
        let one = |m: &str, r: NatRule| BTreeMap::from([(m.to_owned(), r)]);
        let none = BTreeMap::new();
        let k = nat_key("a", "s1", "n1", Family::Ipv4);
        // A former designated edge adds a create core never heard of.
        assert!(
            note_reports(
                &tx,
                "old",
                &none,
                &one(
                    "aaaaaaaaaaaaaaaa",
                    rule("aaaaaaaaaaaaaaaa", &k, RuleState::Owned, "g0")
                ),
                "t1"
            )
            .unwrap()
        );
        // It can't change it afterwards.
        let mut gone = rule("aaaaaaaaaaaaaaaa", &k, RuleState::Removed, "g0");
        assert!(!note_reports(&tx, "old", &none, &one("aaaaaaaaaaaaaaaa", gone.clone()), "t2").unwrap());
        assert_eq!(load_rules(&tx).unwrap().len(), 1);
        // The designated edge reads it back as gone: a tombstone.
        gone.generation = "g1".into();
        assert!(note_reports(&tx, "d", &none, &one("aaaaaaaaaaaaaaaa", gone), "t3").unwrap());
        assert!(load_rules(&tx).unwrap().is_empty());
        // The former edge's stale report doesn't bring it back; nor does an unproven one.
        assert!(
            !note_reports(
                &tx,
                "old",
                &none,
                &one(
                    "aaaaaaaaaaaaaaaa",
                    rule("aaaaaaaaaaaaaaaa", &k, RuleState::Owned, "g0")
                ),
                "t4"
            )
            .unwrap()
        );
        assert!(
            !note_reports(
                &tx,
                "d",
                &none,
                &one(
                    "aaaaaaaaaaaaaaaa",
                    rule("aaaaaaaaaaaaaaaa", &k, RuleState::Unproven, "g0")
                ),
                "t5"
            )
            .unwrap()
        );
        assert!(load_rules(&tx).unwrap().is_empty());
        let stale = rule("aaaaaaaaaaaaaaaa", &k, RuleState::Owned, "g0");
        assert!(!note_reports(&tx, "d", &none, &one("aaaaaaaaaaaaaaaa", stale), "t5").unwrap());
        assert!(load_rules(&tx).unwrap().is_empty());
        // Found on the controller again by the designated edge: back.
        assert!(
            note_reports(
                &tx,
                "d",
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

        // Results: the designated edge's, under the generation in force only.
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
        note_reports(&tx, "old", &res("g1"), &BTreeMap::new(), "t7").unwrap();
        note_reports(&tx, "d", &res("g0"), &BTreeMap::new(), "t8").unwrap();
        let n: i64 = tx
            .query_row("SELECT count(*) FROM unifi_nat_results", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0);
        note_reports(&tx, "d", &res("g1"), &BTreeMap::new(), "t9").unwrap();
        let n: i64 = tx
            .query_row("SELECT count(*) FROM unifi_nat_results", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 1);
    }

    #[test]
    fn only_a_rule_not_proven_now_is_dismissed() {
        let mut c = db();
        let tx = c.transaction().unwrap();
        let k = nat_key("a", "s1", "n1", Family::Ipv4);
        for (m, st, g) in [
            ("1111111111111111", RuleState::Owned, "g1"),
            ("2222222222222222", RuleState::Unproven, "g0"),
            ("3333333333333333", RuleState::Owned, "g0"),
            ("4444444444444444", RuleState::Released, "g1"),
        ] {
            note_reports(
                &tx,
                "d",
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
        let mut i = inputs(Some(controller("d")));
        approve_all(&mut i, &m, "g1");
        let k1 = nat_key("a", "s1", "n1", Family::Ipv4);
        let row = |marker: &str, key: &str, edge: &str, network: &str, state: &str| RuleRow {
            marker: marker.into(),
            key: key.into(),
            owner_edge: edge.into(),
            site: "s1".into(),
            network: network.into(),
            family: Family::Ipv4,
            generation: "g1".into(),
            rule_id: Some(format!("{marker}00000000")),
            state: state.into(),
            error: None,
            reported_by: "d".into(),
            updated_at: "2026-12-13T00:00:00Z".into(),
        };
        i.nat_rules = vec![
            row("1111111111111111", &k1, "a", "n1", "owned"),
            row(
                "2222222222222222",
                &nat_key("a", "s1", "n3", Family::Ipv4),
                "a",
                "n3",
                "owned",
            ),
            row(
                "3333333333333333",
                &nat_key("gone", "s1", "n1", Family::Ipv4),
                "gone",
                "n1",
                "unproven",
            ),
        ];
        assert!(cleanup_pending(&i, &m.edges["a"]));
        assert!(!cleanup_pending(&i, &m.edges["d"]));
        i.nat_rules[1].state = "removed".into();
        assert!(!cleanup_pending(&i, &m.edges["a"]));
        i.nat_rules[1].state = "owned".into();
        let (_, rules) = requests(&i, &m, &m.edges["d"]);
        let remove: BTreeMap<&str, bool> = rules.iter().map(|r| (r.marker.as_str(), r.remove)).collect();
        assert_eq!(
            remove,
            BTreeMap::from([
                ("1111111111111111", false),
                ("2222222222222222", true),
                ("3333333333333333", true)
            ])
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
        assert!(n1.editable && !n1.can_manage, "no read capabilities: {n1:?}");
        // The deleted edge's rule shows as its own row, only without a filter or with its edge.
        assert!(!rs.iter().any(|r| r.edge == "gone"));
        let all = rows(&i, &m, &reports, None);
        let left = all.iter().find(|r| r.edge == "gone").unwrap();
        assert!(!left.editable);
        assert_eq!(left.nat[0].error.as_ref().unwrap().code, "unproven");
        // Isolation: edge b (standalone) has no rows, and a's rows are a's.
        assert!(all.iter().all(|r| r.edge != "b" && r.edge != "d"));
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
        assert!(note_networks(&tx, "a", &[], "t5").unwrap(), "the policy is gone");
        assert!(load_targets(&tx).unwrap().is_empty());
    }
}
