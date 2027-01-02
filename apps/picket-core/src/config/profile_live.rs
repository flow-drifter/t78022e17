//! Profiles' behaviour with live defaults (#71, decision record 0220): like upstreams
//! ([`super::net_live`]), a profile stores its intent and core resolves it on every read from
//! this release's code defaults and the profile's overrides. There are no profile presets.
//!
//! - **Managed** fields never inherit: identity (`id`, `name`, `dns_name`, `colour`, `system`)
//!   and relationships (`allow`, `block`, `forward_zones`, `lookup_providers`, `trial_bundles`).
//! - **Code defaults**: `ProfileDef`'s defaults for every other field: `upstream_group`, `ttl`,
//!   `block_response`, `response_checks`, `query_log`, `temporary_allows`,
//!   `before_answer_budget_ms`, `private_reverse`, `traffic_alerts`.
//! - **Leaves**: `block_response` (its `type` decides whether `ipv4` and `ipv6` apply) and `ttl`
//!   (`min` and `max` are one range), each set or inherited whole. One set with some of its
//!   fields is stored whole, the others as `ProfileDef` reads them, so a read of the profile and
//!   its resolved view agree and a later default never mixes into it.
//! - **Empty objects** set nothing: `"response_checks": {}` is stored as left out, and inherits.
//! - **Overrides**: what the profile stores. A release that changes a default changes every
//!   profile that doesn't set the field; `query_log` among them, so release notes call such a
//!   change out.

use serde_json::{Map, Value};

use super::layers::{self, Resolved, with_managed};
use super::live::View;
use super::model::{EntityKind, Model, ProfileDef};

/// A profile's own fields: identity and relationships, never inherited.
pub const MANAGED: &[&str] = &[
    "id",
    "name",
    "dns_name",
    "colour",
    "system",
    "allow",
    "block",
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
    split(&layers::body(&ProfileDef::default())).1
}

/// A body's managed fields and its overrides (everything else).
pub fn split(body: &Value) -> (Map<String, Value>, Value) {
    layers::split(MANAGED, body)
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
    split(&layers::body(p)).0
}

/// A profile's stored overrides: its intent, else every inheritable field it holds, set here, so
/// none of them is silently replaced by a default (decision record 0220, "Adoption of earlier
/// data").
pub fn stored_of(p: &ProfileDef) -> Value {
    if let Some(s) = &p.stored {
        return s.clone();
    }
    split(&layers::body(p)).1
}

/// The profile resolved from its intent with this release's defaults.
pub fn resolve_definition(p: &ProfileDef) -> Result<ProfileDef, String> {
    if p.stored.as_ref().is_some_and(|s| !s.is_object()) {
        return Err("its stored intent can't be read".into());
    }
    let (mut def, _) = super::unreadable::intent(resolve(&managed_of(p), &stored_of(p)))?;
    def.system = p.system;
    Ok(def)
}

/// The model that holds only `p`, for its own rules.
fn model(p: &ProfileDef) -> Model {
    let mut m = Model::default();
    m.profiles.insert(p.id.clone(), p.clone());
    m
}

/// Why a profile runs its last definition `p` rather than what its intent resolves to now: an
/// intent this release can't read, or behaviour that would be invalid together (a release's new
/// default beside a field the profile sets); `Ok` with the definition otherwise.
pub fn running_definition(p: &ProfileDef) -> Result<ProfileDef, String> {
    let def = resolve_definition(p)?;
    if def != *p
        && let Some(problem) =
            super::validate::new_problem(EntityKind::Profile, &p.id, &model(p), &model(&def))
    {
        return Err(format!("its behaviour would be invalid: {problem}"));
    }
    Ok(def)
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
        chain: layers::chain(None, "profile", managed.get("id")),
        preset_problem: None,
        revision: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::layers::Source;
    use serde_json::json;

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
            &json!({"query_log": "blocked_and_problems", "temporary_allows": {"self_service": true}, "before_answer_budget_ms": 10_000}),
        )
        .unwrap();
        assert_eq!(p.edge.block, ["b"]);
        assert_eq!(
            p.edge.query_log,
            picket_api::edge_config::QueryLog::BlockedAndProblems
        );
        assert!(p.edge.temporary_allows.self_service);
        // Objects merge key by key.
        assert_eq!(
            r.provenance["temporary_allows.self_service"].source,
            Source::Override
        );
        assert_eq!(r.provenance["temporary_allows.ips"].source, Source::Default);
        // An override equal to the default is still an override.
        assert_eq!(p.edge.before_answer_budget_ms, 10_000);
        assert_eq!(r.provenance["before_answer_budget_ms"].source, Source::Override);
        assert_eq!(
            r.provenance["before_answer_budget_ms"].inherited,
            Some(json!(10_000))
        );
        // Managed fields have no provenance.
        assert!(!r.provenance.contains_key("block"));
    }

    #[test]
    fn a_colour_is_the_profiles_own_and_one_of_the_palette() {
        let (own, stored) =
            split(&json!({"id": "p", "name": "P", "colour": "olive", "query_log": "blocked_and_problems"}));
        assert_eq!(stored, json!({"query_log": "blocked_and_problems"}));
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
        let (own, stored) = split(
            &json!({"id": "kids", "name": "Kids", "dns_name": "children", "query_log": "blocked_and_problems"}),
        );
        assert_eq!(stored, json!({"query_log": "blocked_and_problems"}));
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
        assert!(resolve(&managed("p"), &json!({"response_checks": {"bogus": 1}})).is_err());
        assert!(resolve(&managed("p"), &json!({"block_response": {"bogus": 1}})).is_err());
        let e = resolve(&managed("p"), &json!({"query_log": "none"})).unwrap_err();
        assert!(e.contains("expected `all` or `blocked_and_problems`"), "{e}");
        assert!(resolve(&managed("p"), &json!({"before_answer_budget_ms": null})).is_err());
    }

    /// A profile keeps its last definition when what it sets isn't valid in this release any more. An error that its
    /// last definition had too is no reason: the rest follows the defaults.
    #[test]
    fn a_profile_keeps_its_last_definition_only_for_a_new_problem() {
        let profile = |budget: u32, intent: Value| {
            let mut p = ProfileDef {
                id: "kids".into(),
                name: "Kids".into(),
                stored: Some(intent),
                ..ProfileDef::default()
            };
            p.edge.before_answer_budget_ms = budget;
            p.edge.query_log = picket_api::edge_config::QueryLog::BlockedAndProblems;
            p
        };
        let too_long = json!({"before_answer_budget_ms": 20_000});
        let last = profile(150, too_long.clone());
        let why = running_definition(&last).unwrap_err();
        assert!(why.contains("before_answer_budget_ms must be"), "{why}");
        assert_eq!(refreshed(last.clone()), last);

        let now = refreshed(profile(20_000, too_long));
        assert_eq!(now.edge.query_log, picket_api::edge_config::QueryLog::All);
        assert_eq!(now.edge.before_answer_budget_ms, 20_000);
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
