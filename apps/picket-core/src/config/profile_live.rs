//! Profiles' behaviour with live defaults (#71, decision record 0220): like upstreams
//! ([`super::net_live`]), a profile stores its intent and core resolves it on every read from
//! this release's code defaults and the profile's overrides. There are no profile presets.
//!
//! - **Managed** fields never inherit: identity (`id`, `name`, `dns_name`, `colour`, `system`)
//!   and relationships (`allow`, `block`, `upstream_group`, `forward_zones`,
//!   `lookup_providers`, `trial_bundles`).
//! - **Code defaults**: `ProfileDef`'s defaults for every other field: `ttl`, `block_response`,
//!   `response_checks`, `firewall`, `query_log`, `temporary_allows`, `before_answer_budget_ms`,
//!   `private_reverse`, `traffic_alerts`, `browser_list`.
//! - **Leaves**: `block_response` (its `type` decides whether `ipv4` and `ipv6` apply) and `ttl`
//!   (`min` and `max` are one range), each set or inherited whole. One set with some of its
//!   fields is stored whole, the others as `ProfileDef` reads them, so a read of the profile and
//!   its resolved view agree and a later default never mixes into it.
//! - **Empty objects** set nothing: `"firewall": {}` is stored as left out, and inherits.
//! - **Overrides**: what the profile stores. A release that changes a default changes every
//!   profile that doesn't set the field; `query_log` among them, so release notes call such a
//!   change out.

use serde_json::{Map, Value, json};

use super::layers::{self, Resolved};
use super::live::{Layer, View};
use super::model::ProfileDef;

/// A profile's own fields: identity and relationships, never inherited.
pub const MANAGED: &[&str] = &[
    "id",
    "name",
    "dns_name",
    "colour",
    "system",
    "allow",
    "block",
    "upstream_group",
    "forward_zones",
    "lookup_providers",
    "trial_bundles",
];

/// The objects of a profile replaced whole, with the keys each may hold.
pub const LEAVES: &[(&str, &[&str])] = &[
    ("block_response", &["type", "ipv4", "ipv6", "ttl"]),
    ("ttl", &["min", "max"]),
];

fn leaf_paths() -> Vec<&'static str> {
    LEAVES.iter().map(|(p, _)| *p).collect()
}

/// The code defaults (layer 1): every inheritable field.
pub fn defaults() -> Value {
    let mut v = serde_json::to_value(ProfileDef::default()).unwrap_or_else(|_| json!({}));
    if let Some(o) = v.as_object_mut() {
        for k in MANAGED {
            o.remove(*k);
        }
    }
    v
}

/// A body's managed fields and its overrides (everything else).
pub fn split(body: &Value) -> (Map<String, Value>, Value) {
    let mut managed = Map::new();
    let mut stored = Map::new();
    if let Some(o) = body.as_object() {
        for (k, v) in o {
            if MANAGED.contains(&k.as_str()) {
                managed.insert(k.clone(), v.clone());
            } else {
                stored.insert(k.clone(), v.clone());
            }
        }
    }
    (managed, Value::Object(stored))
}

fn with_managed(v: &Value, managed: &Map<String, Value>) -> Value {
    let mut v = v.clone();
    if let Some(o) = v.as_object_mut() {
        for (k, x) in managed {
            o.insert(k.clone(), x.clone());
        }
    }
    v
}

/// Resolves a profile from its managed fields and stored overrides. The definition's `stored` is
/// the intent as it is kept: without empty objects, each leaf it sets whole.
pub fn resolve(managed: &Map<String, Value>, stored: &Value) -> Result<(ProfileDef, Resolved), String> {
    if !stored.is_object() {
        return Err("profile: what it sets must be a JSON object".into());
    }
    let defaults = defaults();
    if let Some(k) = layers::unknown_path(stored, &defaults, LEAVES, "") {
        return Err(format!("profile: unknown field {k:?}"));
    }
    let mut stored = stored.clone();
    layers::prune_empty(&mut stored);
    let r = layers::resolve_with(&defaults, None, &stored, &leaf_paths());
    let mut def: ProfileDef =
        serde_json::from_value(with_managed(&r.effective, managed)).map_err(|e| format!("profile: {e}"))?;
    // A leaf set here is kept whole, as the definition reads it.
    let read = serde_json::to_value(&def).map_err(|e| format!("profile: {e}"))?;
    for (leaf, _) in LEAVES {
        if layers::at(&stored, leaf).is_some() {
            layers::put(&mut stored, leaf, layers::at(&read, leaf).cloned());
        }
    }
    let r = layers::resolve_with(&defaults, None, &stored, &leaf_paths());
    def.stored = Some(stored);
    Ok((def, r))
}

/// A profile's managed fields, as a body carries them.
pub fn managed_of(p: &ProfileDef) -> Map<String, Value> {
    let v = serde_json::to_value(p).unwrap_or_else(|_| json!({}));
    let mut out = Map::new();
    if let Some(o) = v.as_object() {
        for k in MANAGED {
            if let Some(x) = o.get(*k) {
                out.insert((*k).to_string(), x.clone());
            }
        }
    }
    out
}

/// A profile's stored overrides: its intent, else every inheritable field it holds, set here, so
/// none of them is silently replaced by a default (decision record 0220, "Adoption of earlier
/// data").
pub fn stored_of(p: &ProfileDef) -> Value {
    if let Some(s) = &p.stored {
        return s.clone();
    }
    split(&serde_json::to_value(p).unwrap_or_else(|_| json!({}))).1
}

/// The intent a row with none adopts (decision record 0220, "Adoption of earlier data"): every
/// inheritable field its stored body holds, as the row holds it, so a value the definition
/// doesn't write out (a blocked reply's absent address) is taken as the row has it.
pub fn adopted(body: &Value) -> Value {
    split(body).1
}

/// The profile resolved from its intent with this release's defaults.
pub fn resolve_definition(p: &ProfileDef) -> Result<ProfileDef, String> {
    if p.stored.as_ref().is_some_and(|s| !s.is_object()) {
        return Err("its stored intent can't be read".into());
    }
    let (mut def, _) = resolve(&managed_of(p), &stored_of(p))?;
    def.system = p.system;
    Ok(def)
}

/// Why a profile runs its last definition `p` rather than what its intent resolves to now: an
/// intent this release can't read, or behaviour that would be invalid together (a release's new
/// default beside a field the profile sets); `Ok` with the definition otherwise.
pub fn running_definition(p: &ProfileDef) -> Result<ProfileDef, String> {
    let def = resolve_definition(p)?;
    if def != *p
        && let Some(problem) = new_problem(p, &def)
    {
        return Err(format!("its behaviour would be invalid: {problem}"));
    }
    Ok(def)
}

/// An error the profile's own rules find in `new` and not in `old`.
fn new_problem(old: &ProfileDef, new: &ProfileDef) -> Option<String> {
    let errors = |p: &ProfileDef| -> Vec<super::validate::Issue> {
        let mut m = super::model::Model::default();
        m.profiles.insert(p.id.clone(), p.clone());
        // No rule of this model reads the time.
        super::validate::validate(&m, jiff::Timestamp::UNIX_EPOCH)
            .into_iter()
            .filter(|i| {
                i.severity == super::validate::Severity::Error && i.entity == "profile" && i.id == p.id
            })
            .collect()
    };
    let before = errors(old);
    errors(new)
        .into_iter()
        .find(|i| !before.iter().any(|b| b.code == i.code && b.field == i.field))
        .map(|i| i.message)
}

/// The revision of a profile's stored intent and definition, as one read gives them: what a save
/// conditional on that read compares (`SaveOpts::base_revision`, `View.revision`).
pub fn revision(p: &ProfileDef) -> [u8; 16] {
    layers::revision(&stored_of(p), &serde_json::to_value(p).unwrap_or_default())
}

/// [`running_definition`] for a load: kept as it is when it can't be resolved.
pub fn refreshed(p: ProfileDef) -> ProfileDef {
    match running_definition(&p) {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(profile = %p.id, error = %e, "a profile's stored intent doesn't resolve; keeping its last definition");
            p
        }
    }
}

/// `GET profiles/{id}/resolved` and `POST profile-drafts/resolve`: the intent, what it inherits,
/// what it runs with, and where each field comes from.
pub fn view(managed: &Map<String, Value>, stored: &Value) -> View {
    // What a read of the profile returns, where the intent resolves: the two never disagree.
    let (r, stored, effective) = match resolve(managed, stored) {
        Ok((def, r)) => {
            let stored = def.stored.clone().unwrap_or_else(|| stored.clone());
            (r, stored, serde_json::to_value(&def).unwrap_or_default())
        }
        Err(_) => {
            let r = layers::resolve_with(&defaults(), None, stored, &leaf_paths());
            let effective = with_managed(&r.effective, managed);
            (r, stored.clone(), effective)
        }
    };
    View {
        stored: with_managed(&stored, managed),
        inherited: r.inherited,
        effective,
        provenance: r.provenance,
        chain: vec![
            Layer {
                layer: "defaults".into(),
                id: None,
                title: None,
            },
            Layer {
                layer: "profile".into(),
                id: managed.get("id").and_then(Value::as_str).map(str::to_string),
                title: None,
            },
        ],
        preset_problem: None,
        revision: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::layers::Source;

    fn managed(id: &str) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("id".into(), json!(id));
        m.insert("name".into(), json!(id));
        m.insert("dns_name".into(), json!(id));
        m.insert("block".into(), json!(["b"]));
        m
    }

    #[test]
    fn a_profile_inherits_what_it_leaves_out_and_keeps_what_it_sets() {
        let (p, r) = resolve(
            &managed("kids"),
            &json!({"query_log": "none", "firewall": {"grace_s": 60}, "before_answer_budget_ms": 150}),
        )
        .unwrap();
        assert_eq!(p.edge.block, ["b"]);
        assert_eq!(p.edge.query_log, picket_api::edge_config::QueryLog::None);
        assert_eq!(p.edge.firewall.grace_s, 60);
        // Objects merge key by key.
        assert!(p.edge.firewall.add_entries);
        assert_eq!(r.provenance["firewall.grace_s"].source, Source::Override);
        assert_eq!(r.provenance["firewall.add_entries"].source, Source::Default);
        // An override equal to the default is still an override.
        assert_eq!(p.edge.before_answer_budget_ms, 150);
        assert_eq!(r.provenance["before_answer_budget_ms"].source, Source::Override);
        assert_eq!(
            r.provenance["before_answer_budget_ms"].inherited,
            Some(json!(150))
        );
        // Managed fields have no provenance.
        assert!(!r.provenance.contains_key("block"));
    }

    #[test]
    fn a_colour_is_the_profiles_own_and_one_of_the_palette() {
        let (own, stored) = split(&json!({"id": "p", "name": "P", "colour": "olive", "query_log": "none"}));
        assert_eq!(stored, json!({"query_log": "none"}));
        let (p, r) = resolve(&own, &stored).unwrap();
        assert_eq!(p.colour, crate::config::model::ProfileColour::Olive);
        assert!(!r.provenance.contains_key("colour"));
        assert!(defaults().get("colour").is_none());
        let mut green = own;
        green.insert("colour".into(), json!("green"));
        assert!(resolve(&green, &stored).is_err());
    }

    #[test]
    fn a_dns_name_is_managed_and_never_inherited() {
        let (own, stored) =
            split(&json!({"id": "kids", "name": "Kids", "dns_name": "children", "query_log": "none"}));
        assert_eq!(stored, json!({"query_log": "none"}));
        let (p, r) = resolve(&own, &stored).unwrap();
        assert_eq!(p.edge.dns_name, "children");
        assert!(!r.provenance.contains_key("dns_name"));
        assert!(defaults().get("dns_name").is_none());
    }

    #[test]
    fn a_blocked_reply_and_the_ttl_range_are_set_whole() {
        let (p, r) = resolve(
            &managed("p"),
            &json!({"block_response": {"type": "custom_ip", "ipv4": "192.0.2.1"}, "ttl": {"max": 60}}),
        )
        .unwrap();
        // Nothing of the default's blocked reply is mixed in: its lifetime is the type's own.
        assert_eq!(r.provenance["block_response"].source, Source::Override);
        assert!(!r.provenance.contains_key("block_response.ttl"));
        assert_eq!(
            p.edge.block_response.ttl,
            picket_api::edge_config::BlockResponse::default().ttl
        );
        assert_eq!(p.edge.ttl.max, 60);
        assert_eq!(p.edge.ttl.min, 0);
        assert_eq!(r.provenance["ttl"].source, Source::Override);
    }

    #[test]
    fn unknown_fields_and_bad_values_are_refused() {
        assert!(resolve(&managed("p"), &json!({"bogus": 1})).is_err());
        assert!(resolve(&managed("p"), &json!({"firewall": {"bogus": 1}})).is_err());
        assert!(resolve(&managed("p"), &json!({"block_response": {"bogus": 1}})).is_err());
        assert!(resolve(&managed("p"), &json!({"query_log": "sometimes"})).is_err());
        assert!(resolve(&managed("p"), &json!({"before_answer_budget_ms": null})).is_err());
    }

    #[test]
    fn a_profile_without_an_intent_keeps_every_value_it_holds() {
        let p = ProfileDef {
            id: "old".into(),
            ..ProfileDef::default()
        };
        let stored = stored_of(&p);
        assert_eq!(stored["query_log"], json!("all"));
        assert!(stored.get("block").is_none() && stored.get("id").is_none());
        let view = view(&managed_of(&p), &stored);
        assert_eq!(view.provenance["query_log"].source, Source::Override);
        // With an intent, what it leaves out is the default's.
        let fresh = resolve_definition(&ProfileDef {
            stored: Some(json!({})),
            ..p
        })
        .unwrap();
        assert_eq!(fresh.stored, Some(json!({})));
    }

    #[test]
    fn an_unreadable_intent_keeps_the_last_definition() {
        let mut p = ProfileDef {
            id: "x".into(),
            stored: Some(Value::String("{broken".into())),
            ..ProfileDef::default()
        };
        p.edge.before_answer_budget_ms = 999;
        assert_eq!(refreshed(p.clone()), p);
    }
}
