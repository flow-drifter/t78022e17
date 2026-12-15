//! `unifi_member_without_client`: a client group lists a MAC the controller has no client record
//! of, saved or active (a client forgotten in UniFi keeps its memberships). One alert per edge and
//! MAC. The membership itself stays as it is, and so does the policy it gives, until an operator
//! removes it (`POST unifi/writes` with `if_no_record`).
//!
//! Only complete reads that replace the snapshot count: the first one without a record may have
//! caught a change halfway, so the alert waits until the read before it found none either. An open
//! alert follows each such read, and ends with the first that has a record again or no group that
//! lists the MAC.

use std::collections::BTreeSet;

use picket_api::unifi::SiteInventory;
use rusqlite::{Transaction, params};
use serde_json::{Value, json};

use super::{BindingKind, Controller, store};
use crate::alerts::{Alerts, Changes, RaiseSpec, Severity};

const KIND: &str = "unifi_member_without_client";

/// Follows a complete read `now` of controller `c`, before it replaces the edge's snapshot (the
/// read before it).
pub fn follow(
    tx: &Transaction<'_>,
    alerts: &Alerts,
    c: &Controller,
    now: &SiteInventory,
    ch: &mut Changes,
) -> rusqlite::Result<()> {
    let edge = c.edge.as_str();
    let key = |mac: &str| format!("{KIND}:{edge}:{mac}");
    let members: Vec<_> = now.clients.iter().filter(|m| m.group_only).collect();
    let keys: BTreeSet<String> = members.iter().map(|m| key(&m.mac)).collect();
    // One resolved by hand counts too: its cause is gone, so it can't be reopened.
    let raised: Vec<String> = tx
        .prepare(
            "SELECT dedupe_key FROM alerts WHERE kind = ?1 AND edge_id = ?2
               AND (state = 'open' OR resolved_by_hand = 1)",
        )?
        .query_map(params![KIND, edge], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for k in raised.iter().filter(|k| !keys.contains(*k)) {
        alerts.resolve_in(tx, k, Some(&json!({"by": "complete_read"})), ch)?;
    }
    if members.is_empty() {
        return Ok(());
    }
    let before = store::snapshot_inventory(tx, edge)?.unwrap_or_default();
    let before: BTreeSet<&str> = before
        .clients
        .iter()
        .filter(|m| m.group_only)
        .map(|m| m.mac.as_str())
        .collect();
    let bindings = store::bindings(tx, Some(edge))?;
    for m in members {
        let groups: Vec<Value> = now
            .groups
            .iter()
            .filter(|g| m.groups.contains(&g.id))
            .map(|g| {
                let profile = bindings
                    .iter()
                    .find(|b| {
                        b.kind == BindingKind::ClientGroup && b.object == g.id && b.generation == c.generation
                    })
                    .map(|b| &b.profile);
                json!({"id": g.id, "name": g.name, "profile": profile})
            })
            .collect();
        let spec = RaiseSpec::new(
            KIND,
            Severity::Warning,
            key(&m.mac),
            "UniFi group member has no client record",
            json!({"edge": edge, "generation": c.generation, "mac": m.mac, "groups": groups}),
        )
        .edge(edge);
        if Alerts::is_open_in(tx, &spec.dedupe_key)? {
            alerts.refresh_open_in(tx, &spec, ch)?;
        } else if before.contains(m.mac.as_str()) {
            alerts.raise_in(tx, &spec, ch)?;
        }
    }
    Ok(())
}
