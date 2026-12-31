//! `unifi_profiles_lost`: networks whose profile or destination access was set under another
//! controller generation. It doesn't apply any more ([`super::binding_state`], [`super::nat`]), so the edge refuses
//! their DNS and opens nothing for them. One alert per edge, raised with the change of the console itself, and
//! kept by [`super::watch`] until nothing is left of the old settings: each was confirmed, or removed.

use std::collections::BTreeMap;

use picket_api::edge_config::FwMode;
use picket_api::unifi::NONE_PROFILE;
use rusqlite::Transaction;
use serde_json::json;

use super::{Controller, nat, store};
use crate::alerts::{RaiseSpec, Severity};

pub const KIND: &str = "unifi_profiles_lost";
/// Most networks the title names.
const NAMED: usize = 5;

const STEPS: &str = "In Networks, check that these are the networks you expect. If UniFi still lists them, confirm their \
     profile and destination access there. If it lists them as new networks, set the profile and destination \
     access of the new ones, and for the old entries remove the assignments and turn the destination access off.";

/// The alert for `c`'s edge, called `name`; `None` when every setting is of the generation in force.
pub fn alert(tx: &Transaction<'_>, c: &Controller, name: &str) -> rusqlite::Result<Option<RaiseSpec>> {
    let bindings = store::bindings(tx, Some(&c.edge))?;
    let names: BTreeMap<&str, &str> = bindings
        .iter()
        .map(|b| (b.object.as_str(), b.name_at_bind.as_str()))
        .collect();
    let named = |id: &str| names.get(id).map_or_else(|| id.to_owned(), |n| (*n).to_owned());
    let old = |additional: bool| -> BTreeMap<String, String> {
        bindings
            .iter()
            .filter(|b| {
                b.generation != c.generation && b.profile != NONE_PROFILE && b.additional == additional
            })
            .map(|b| (b.object.clone(), named(&b.object)))
            .collect()
    };
    let profile = old(false);
    let mut additional = old(true);
    additional.retain(|id, _| !profile.contains_key(id));
    let access: BTreeMap<String, String> = nat::load_approvals(tx)?
        .into_iter()
        .filter(|((edge, _), a)| {
            *edge == c.edge && a.generation != c.generation && a.policy.destination != FwMode::Off
        })
        .map(|((_, network), _)| (network.clone(), named(&network)))
        .collect();
    let lost: Vec<String> = [
        ("has", "have", "no profile, so DNS is refused there", &profile),
        ("may", "may", "no longer name additional profiles", &additional),
        ("has", "have", "no destination access", &access),
    ]
    .into_iter()
    .filter(|(.., networks)| !networks.is_empty())
    .map(|(one, several, what, networks)| {
        let verb = if networks.len() == 1 { one } else { several };
        format!("{} {verb} {what}", listed(networks))
    })
    .collect();
    if lost.is_empty() {
        return Ok(None);
    }
    let title = format!(
        "Edge {name}: its UniFi controller changed. Until it is confirmed again, {}",
        lost.join("; ")
    );
    let key = format!("{KIND}:{}", c.edge);
    let details = json!({"edge": c.edge, "without_profile": profile, "without_additional": additional, "without_access": access, "steps": STEPS});
    Ok(Some(
        RaiseSpec::new(KIND, Severity::Critical, key, title, details).edge(&c.edge),
    ))
}

fn listed(networks: &BTreeMap<String, String>) -> String {
    let mut names: Vec<String> = networks
        .values()
        .take(NAMED)
        .map(|n| crate::util::sanitize_for_message(n, 64))
        .collect();
    if networks.len() > NAMED {
        names.push(format!("{} more", networks.len() - NAMED));
    }
    names.join(", ")
}
