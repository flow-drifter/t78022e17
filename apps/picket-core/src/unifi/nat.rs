//! UniFi network DNS redirection on core (#729 §5): the designated edge's port-53 NAT intents,
//! and what edges report back.
//!
//! - **Intents** ([`intents`]): every integrated edge's network that checks or manages its
//!   redirect gets one per redirected family, keyed by edge, network and family
//!   ([`picket_api::unifi_nat::nat_key`]), listed in the designated edge's manifest only. Their
//!   target is the listener the integrated edge last reported for that network and family
//!   ([`note_networks`]), never one core works out from the config: a new listener is used only
//!   once the edge reports it bound, and an edge that stops reporting keeps its last target, so
//!   the redirect stays and its queries fail closed. A policy turned off, an edge deleted or
//!   moved to another site drops its intents, and the designated edge removes the rules Picket
//!   owns under them.
//! - **Reports**: each integrated edge's `unifi_networks` (`unifi_network_status`) and the
//!   designated edge's `applied.controller_nat` (`unifi_nat_results`).

use std::collections::BTreeMap;
use std::net::SocketAddr;

use picket_api::unifi_nat::{
    Family, MAX_NAT_INTENTS, NatIntent, NatResult, NetworkStatus, RedirectMode, nat_key,
};
use rusqlite::{Connection, Transaction, params};

use super::Controller;
use crate::config::Model;
use crate::config::model::EdgeDef;

/// The targets integrated edges reported: (edge, network, family) → listener.
pub type Targets = BTreeMap<(String, String, Family), SocketAddr>;

pub fn load_targets(c: &Connection) -> rusqlite::Result<Targets> {
    let mut st = c.prepare(
        "SELECT edge_id, network_id, family, target FROM unifi_network_status WHERE target IS NOT NULL",
    )?;
    let rows = st.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
        ))
    })?;
    let mut out = Targets::new();
    for row in rows {
        let (e, n, f, t) = row?;
        if let (Some(f), Ok(t)) = (Family::parse(&f), t.parse::<SocketAddr>()) {
            out.insert((e, n, f), t);
        }
    }
    Ok(out)
}

/// The NAT intents of the designated edge `def`: none for any other edge.
pub fn intents(
    controller: Option<&Controller>,
    targets: &Targets,
    model: &Model,
    def: &EdgeDef,
) -> Vec<NatIntent> {
    if controller.is_none_or(|c| c.edge != def.id) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for e in model.edges.values() {
        let Some(site) = super::edge_site(e) else { continue };
        for p in e
            .settings
            .unifi
            .networks
            .iter()
            .filter(|p| p.redirect != RedirectMode::Off)
        {
            for f in p.redirected() {
                out.push(NatIntent {
                    key: nat_key(&e.id, &p.network, *f),
                    site: site.to_owned(),
                    network: p.network.clone(),
                    family: *f,
                    mode: p.redirect,
                    target: targets.get(&(e.id.clone(), p.network.clone(), *f)).copied(),
                });
            }
        }
    }
    out.sort_by(|a, b| a.key.cmp(&b.key));
    if out.len() > MAX_NAT_INTENTS {
        tracing::warn!(
            intents = out.len(),
            "more port-53 NAT intents than a manifest carries: the designated edge gets none until fewer are configured"
        );
        // A cut list would decommission the rules it leaves out; the edge keeps all of them
        // while the list is over its bound instead.
        out.truncate(MAX_NAT_INTENTS + 1);
    }
    out
}

fn state_text<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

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
            tx.execute(
                "INSERT INTO unifi_network_status(edge_id, network_id, family, interface, ingress_reason,
                     dns_state, dns_reason, destination_state, destination_reason, target, target_at, reported_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, CASE WHEN ?10 IS NULL THEN NULL ELSE ?11 END, ?11)
                 ON CONFLICT(edge_id, network_id, family) DO UPDATE SET
                     interface = excluded.interface, ingress_reason = excluded.ingress_reason,
                     dns_state = excluded.dns_state, dns_reason = excluded.dns_reason,
                     destination_state = excluded.destination_state,
                     destination_reason = excluded.destination_reason,
                     target = COALESCE(excluded.target, unifi_network_status.target),
                     target_at = COALESCE(excluded.target_at, unifi_network_status.target_at),
                     reported_at = excluded.reported_at",
                params![
                    edge,
                    n.network,
                    f.family.as_str(),
                    n.interface,
                    n.ingress_reason,
                    state_text(&f.dns),
                    f.dns_reason,
                    state_text(&f.destination),
                    f.destination_reason,
                    f.target.map(|t| t.to_string()),
                    now,
                ],
            )?;
        }
    }
    Ok(load_targets(tx)? != before)
}

/// Replaces the designated edge's NAT results with what it reported.
pub fn note_results(
    tx: &Transaction<'_>,
    edge: &str,
    results: &BTreeMap<String, NatResult>,
    now: &str,
) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM unifi_nat_results WHERE edge_id = ?1", [edge])?;
    for (k, r) in results {
        tx.execute(
            "INSERT OR REPLACE INTO unifi_nat_results(intent_key, edge_id, state, rule_id, matched, conflicts,
                 drift, error_code, error_detail, checked_at, reported_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                k,
                edge,
                state_text(&r.state),
                r.rule_id,
                r.matched,
                r.conflicts.join(" "),
                r.drift,
                r.error.as_ref().map(|e| e.code.clone()),
                r.error.as_ref().map(|e| e.detail.clone()),
                r.at,
                now,
            ],
        )?;
    }
    Ok(())
}

/// The designated edge, if a controller is set.
pub fn designated(c: &Connection) -> rusqlite::Result<Option<String>> {
    Ok(super::store::controller(c)?.map(|c| c.edge))
}

/// An edge is deleted: its reports go (its intents go with its settings).
pub fn forget_edge(tx: &Transaction<'_>, edge: &str) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM unifi_network_status WHERE edge_id = ?1", [edge])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use picket_api::unifi_nat::{FamilyStatus, Ipv6Dns, NetworkPolicy};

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

    #[test]
    fn only_the_designated_edge_gets_intents_with_reported_targets() {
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
        let mut t = Targets::new();
        t.insert(
            ("a".into(), "n1".into(), Family::Ipv4),
            "192.168.1.1:53".parse().unwrap(),
        );
        let c = controller("d");
        assert!(intents(Some(&c), &t, &m, &m.edges["a"]).is_empty());
        assert!(intents(None, &t, &m, &m.edges["d"]).is_empty());
        let i = intents(Some(&c), &t, &m, &m.edges["d"]);
        // n1 both families, n2 IPv4 only; n3 off and the standalone edge's policy are skipped.
        assert_eq!(i.len(), 3);
        let n1v4 = i
            .iter()
            .find(|x| x.network == "n1" && x.family == Family::Ipv4)
            .unwrap();
        assert_eq!(n1v4.key, nat_key("a", "n1", Family::Ipv4));
        assert_eq!(n1v4.target, Some("192.168.1.1:53".parse().unwrap()));
        assert_eq!(n1v4.site, "s1");
        assert!(
            i.iter()
                .any(|x| x.network == "n1" && x.family == Family::Ipv6 && x.target.is_none())
        );
        assert!(
            i.iter()
                .any(|x| x.network == "n2" && x.mode == RedirectMode::Check)
        );
    }

    #[test]
    fn targets_survive_reports_without_one() {
        let mut c = rusqlite::Connection::open_in_memory().unwrap();
        c.execute_batch(crate::db::schema::CORE.sql).unwrap();
        let tx = c.transaction().unwrap();
        let report = |target: Option<&str>| {
            vec![NetworkStatus {
                network: "n1".into(),
                families: vec![FamilyStatus {
                    family: Family::Ipv4,
                    target: target.map(|t| t.parse().unwrap()),
                    ..Default::default()
                }],
                ..Default::default()
            }]
        };
        assert!(note_networks(&tx, "a", &report(Some("192.168.1.1:53")), "t1").unwrap());
        assert!(!note_networks(&tx, "a", &report(None), "t2").unwrap(), "kept");
        assert_eq!(
            load_targets(&tx).unwrap()[&("a".into(), "n1".into(), Family::Ipv4)],
            "192.168.1.1:53".parse().unwrap()
        );
        assert!(note_networks(&tx, "a", &report(Some("192.168.1.1:5353")), "t3").unwrap());
        assert!(note_networks(&tx, "a", &[], "t4").unwrap(), "the policy is gone");
        assert!(load_targets(&tx).unwrap().is_empty());
    }
}
