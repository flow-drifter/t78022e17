//! UniFi Network 11 gives nearly every object a new id (`docs/decisions/0350-unifi-ids-that-change.md`). The guard
//! knows its own by their ids, so it takes over the new ones: otherwise they would count as gone and be made again,
//! which UniFi refuses, and `cleanup-orphans` would delete them while they are in use.
//!
//! Only UniFi's networks name their old id. Another object is the recorded one if it is the only one that isn't
//! recorded, has an id of the new form, and holds exactly what [`StateLedger::contents`] has of it, name
//! included. The others stay as they are, for a person to look at. Nothing in UniFi changes here.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::Result;
use picket_unifi::api::{WNetwork, is_new_id, is_old_id, nat_path, networks_path};
use picket_unifi::ledger::{ResourceKind, StateLedger};
use serde_json::{Value, json};

use crate::unifi::{
    UnifiTransport, expect_json_array, group_contents, list, list_firewall_groups, list_wan_slas,
    normalize_nat_rule, save_unifi_ledger, sla_contents,
};

/// Gives what `ledger` records the ids UniFi has for it now, and saves it at `save_to`.
pub fn take_over(
    site: &str,
    client: &mut dyn UnifiTransport,
    ledger: &mut StateLedger,
    save_to: Option<&Path>,
) -> Result<()> {
    let own = ledger.resources.iter().map(|r| &r.unifi_id);
    if !own.chain(ledger.prior.wan_slas.keys()).any(|id| is_old_id(id)) {
        return Ok(());
    }
    let networks: Vec<WNetwork> = list(client, &networks_path(site, None))?;
    let mut new: BTreeMap<String, String> = networks
        .iter()
        .filter_map(|n| {
            Some((
                n.legacy_id.clone().filter(|id| is_old_id(id))?,
                n.id.as_live().to_owned(),
            ))
        })
        .collect();
    if new.is_empty() {
        // Before the update, or every network was made after it.
        return Ok(());
    }

    let mut objects: Vec<(ResourceKind, String, Value)> = Vec::new();
    for g in list_firewall_groups(site, client)? {
        objects.push((ResourceKind::FirewallGroup, g.id.clone(), group_contents(&g)));
    }
    for s in list_wan_slas(site, client)? {
        objects.push((ResourceKind::WanSla, s.id.clone(), sla_contents(&s)));
    }
    let path = nat_path(site, None);
    let rules = client.request("GET", &path, None)?;
    for r in expect_json_array(&rules, &path)? {
        let id = r["_id"].as_str().unwrap_or_default().to_owned();
        objects.push((ResourceKind::NatRule, id, json!(normalize_nat_rule(r))));
    }

    // Rules last: they name the groups.
    for kind in [
        ResourceKind::FirewallGroup,
        ResourceKind::WanSla,
        ResourceKind::NatRule,
    ] {
        for id in recorded_ids(ledger, kind) {
            let known: BTreeSet<&String> = new.values().chain(ledger.contents.keys()).collect();
            let listed = objects.iter().any(|(k, o, _)| *k == kind && *o == id);
            let Some(held) = ledger.contents.get(&id).filter(|_| is_old_id(&id) && !listed) else {
                continue;
            };
            let name = held["name"].clone();
            let held = with_new_ids(held, &new);
            let held = if kind == ResourceKind::NatRule {
                json!(normalize_nat_rule(&held))
            } else {
                held
            };
            let mut same = objects
                .iter()
                .filter(|(k, o, v)| *k == kind && is_new_id(o) && !known.contains(o) && *v == held);
            let mut found = same.next().filter(|_| same.next().is_none());
            if found.is_none() && !ledger.resources.iter().any(|r| r.unifi_id == id) {
                // An administrator's WAN SLA, which they may have changed since: its name will do.
                let mut named = objects.iter().filter(|(k, o, v)| {
                    *k == kind && is_new_id(o) && !known.contains(o) && v["name"] == name
                });
                found = named.next().filter(|_| named.next().is_none());
            }
            if let Some((_, now, _)) = found {
                new.insert(id, now.clone());
            }
        }
    }
    let changed = rename(ledger, &new);
    if changed > 0 {
        println!(
            "UniFi gave its objects new ids: took over those of {changed} the guard uses. Nothing in UniFi was changed."
        );
        if save_to.is_some() {
            save_unifi_ledger(save_to, ledger)?;
        }
    }
    for sla in ledger.prior.wan_slas.values().filter(|sla| is_old_id(sla)) {
        eprintln!(
            "WARNING: UniFi gave its objects new ids, and the WAN SLA {:?} that a WAN had before the guard's can't be \
             found any more. Removing the guard gives that WAN UniFi's default",
            ledger
                .contents
                .get(sla)
                .and_then(|s| s["name"].as_str())
                .unwrap_or(sla)
        );
    }
    let left = ledger.resources.iter().filter(|r| is_old_id(&r.unifi_id)).count();
    if left > 0 {
        eprintln!(
            "WARNING: UniFi gave its objects new ids, and {left} the guard made can't be told from others for certain. \
             Look in UniFi for firewall groups, NAT rules and WAN SLAs whose names start with PicketGuard, and run \
             'picket-unifi-guard cleanup-orphans --unifi' to list those the guard doesn't know. With --yes it deletes \
             them; then run 'picket-unifi-guard provision-unifi'"
        );
    }
    Ok(())
}

/// The recorded ids of `kind`: the guard's own, and the administrator's WAN SLAs that an uninstall brings back.
fn recorded_ids(ledger: &StateLedger, kind: ResourceKind) -> Vec<String> {
    let own = ledger
        .resources
        .iter()
        .filter(|r| r.kind == kind)
        .map(|r| r.unifi_id.clone());
    let prior = ledger
        .prior
        .wan_slas
        .values()
        .filter(|_| kind == ResourceKind::WanSla)
        .cloned();
    own.chain(prior).collect::<BTreeSet<_>>().into_iter().collect()
}

/// `v` with every id in it that is in `new` replaced.
fn with_new_ids(v: &Value, new: &BTreeMap<String, String>) -> Value {
    match v {
        Value::String(s) => new.get(s).unwrap_or(s).as_str().into(),
        Value::Array(a) => a.iter().map(|v| with_new_ids(v, new)).collect(),
        Value::Object(o) => o.iter().map(|(k, v)| (k.clone(), with_new_ids(v, new))).collect(),
        other => other.clone(),
    }
}

/// Replaces the ids in `ledger`, and says how many of the guard's objects got another.
fn rename(ledger: &mut StateLedger, new: &BTreeMap<String, String>) -> usize {
    let now = |id: &String| new.get(id).unwrap_or(id).clone();
    let mut changed = 0;
    for r in &mut ledger.resources {
        let id = now(&r.unifi_id);
        changed += usize::from(id != r.unifi_id);
        r.unifi_id = id;
        // A rule's key ends with its WAN.
        if let Some((key, wan)) = r.logical_key.rsplit_once(':')
            && let Some(wan) = new.get(wan)
        {
            r.logical_key = format!("{key}:{wan}");
        }
    }
    let prior = std::mem::take(&mut ledger.prior.wan_slas);
    ledger.prior.wan_slas = prior.iter().map(|(wan, sla)| (now(wan), now(sla))).collect();
    ledger.portless_wan_rules = ledger.portless_wan_rules.iter().map(now).collect();
    let contents = std::mem::take(&mut ledger.contents);
    ledger.contents = contents
        .iter()
        .map(|(id, v)| (now(id), with_new_ids(v, new)))
        .collect();
    changed
}
