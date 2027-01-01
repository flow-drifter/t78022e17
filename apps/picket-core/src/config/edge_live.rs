//! Edges' settings with live defaults (#71, decision record 0220): an edge stores its intent and
//! core resolves its settings on every read: the code defaults (`EdgeSettings`'), then the edge's
//! overrides.
//!
//! - **Managed** fields never inherit: identity (`id`, `name`, `key`, `created_at`), `unifi`
//!   (this edge's UniFi network policies and controller), and `logging.retention_h`, which follows
//!   core's `retention.short_term` whatever is stored.
//! - Everything else inherits key by key: `auto_update`, `name_reader`, the memory budgets, `cache`, `limits`,
//!   `logging`'s spool and batch settings and `firewall.ack_wait_ms`.
//!
//! An inherited change reaches every edge at its first start with the new release: each gets a
//! new configuration. Memory budgets are where that needs care (decision record 0230): a release
//! that raises one raises it on every edge that doesn't set it.

use serde_json::{Value, json};

use super::layers::{self, Resolved};
use super::live::{Layer, View};
use super::model::EdgeDef;
use crate::error::CoreResult;

/// The edge's own top-level fields.
pub const MANAGED: &[&str] = &["id", "name", "key", "created_at", "unifi"];

/// The edge's own fields inside its settings' objects.
pub const MANAGED_PATHS: &[&str] = &["logging.retention_h"];

fn all_managed() -> impl Iterator<Item = &'static str> {
    MANAGED.iter().chain(MANAGED_PATHS).copied()
}

/// The code defaults: every inheritable setting.
pub fn defaults() -> Value {
    let mut v = serde_json::to_value(EdgeDef::default()).unwrap_or_else(|_| json!({}));
    for p in all_managed() {
        layers::put(&mut v, p, None);
    }
    // Written only when on: an override may still set it.
    layers::put(&mut v, "logging.query_waterfall", Some(json!(false)));
    v
}

/// A body's managed fields (at their paths) and its overrides (everything else).
pub fn split(body: &Value) -> (Value, Value) {
    let mut managed = json!({});
    let mut stored = if body.is_object() { body.clone() } else { json!({}) };
    for p in all_managed() {
        if let Some(x) = layers::at(&stored, p).cloned() {
            layers::put(&mut managed, p, Some(x));
            layers::put(&mut stored, p, None);
        }
    }
    // An empty object sets nothing, one left empty by taking its managed fields out included.
    layers::prune_empty(&mut stored);
    (managed, stored)
}

fn with_managed(v: &Value, managed: &Value) -> Value {
    let mut v = v.clone();
    for p in all_managed() {
        if let Some(x) = layers::at(managed, p) {
            layers::put(&mut v, p, Some(x.clone()));
        }
    }
    v
}

/// Resolves an edge from its managed fields and stored overrides.
pub fn resolve(managed: &Value, stored: &Value) -> Result<(EdgeDef, Resolved), String> {
    if !stored.is_object() {
        return Err("edge: what it sets must be a JSON object".into());
    }
    if let Some(k) = layers::unknown_path(stored, &defaults(), &[], "") {
        return Err(format!("edge: unknown setting {k:?}"));
    }
    let mut stored = stored.clone();
    layers::prune_empty(&mut stored);
    let r = layers::resolve(&defaults(), None, &stored);
    let mut def: EdgeDef =
        serde_json::from_value(with_managed(&r.effective, managed)).map_err(|e| format!("edge: {e}"))?;
    def.stored = Some(stored);
    Ok((def, r))
}

/// An edge's managed fields, as a body carries them.
pub fn managed_of(e: &EdgeDef) -> Value {
    split(&serde_json::to_value(e).unwrap_or_else(|_| json!({}))).0
}

/// An edge's stored overrides: its intent, else every inheritable setting it holds, set here
/// (decision record 0220, "Adoption of earlier data").
pub fn stored_of(e: &EdgeDef) -> Value {
    if let Some(s) = &e.stored {
        return s.clone();
    }
    split(&serde_json::to_value(e).unwrap_or_else(|_| json!({}))).1
}

/// `e`'s intent, as a body carries it, with `networks` as its UniFi network policies.
pub fn with_networks(e: &EdgeDef, networks: &[picket_api::unifi_nat::NetworkPolicy]) -> CoreResult<Value> {
    super::unreadable::check(e.stored.as_ref(), "edge")?;
    let mut body = e.stored.clone().unwrap_or_else(|| json!({}));
    if let (Some(b), Value::Object(managed)) = (body.as_object_mut(), managed_of(e)) {
        b.extend(managed);
    }
    layers::put(&mut body, "unifi.networks", Some(json!(networks)));
    Ok(body)
}

/// The edge resolved from its intent with this release's defaults.
pub fn resolve_definition(e: &EdgeDef) -> Result<EdgeDef, String> {
    if e.stored.as_ref().is_some_and(|s| !s.is_object()) {
        return Err("its stored intent can't be read".into());
    }
    super::unreadable::intent(resolve(&managed_of(e), &stored_of(e))).map(|(d, _)| d)
}

/// Why an edge runs its last settings `e` rather than what its intent resolves to now: an intent
/// this release can't read, or settings that would be invalid together; `Ok` with the
/// definition otherwise.
pub fn running_definition(e: &EdgeDef) -> Result<EdgeDef, String> {
    let def = resolve_definition(e)?;
    if def != *e
        && let Some(problem) = new_problem(e, &def)
    {
        return Err(format!("its settings would be invalid: {problem}"));
    }
    Ok(def)
}

/// An error the edge's own rules find in `new` and not in `old`.
fn new_problem(old: &EdgeDef, new: &EdgeDef) -> Option<String> {
    let errors = |e: &EdgeDef| -> Vec<super::validate::Issue> {
        let mut m = super::model::Model::default();
        m.edges.insert(e.id.clone(), e.clone());
        // No rule of this model reads the time.
        super::validate::validate(&m, jiff::Timestamp::UNIX_EPOCH)
            .into_iter()
            .filter(|i| i.severity == super::validate::Severity::Error && i.entity == "edge" && i.id == e.id)
            .collect()
    };
    let before = errors(old);
    errors(new)
        .into_iter()
        .find(|i| !before.iter().any(|b| b.code == i.code && b.field == i.field))
        .map(|i| i.message)
}

/// The revision of an edge's stored intent and settings, as one read gives them: what a save
/// conditional on that read compares (`SaveOpts::base_revision`, `View.revision`).
pub fn revision(e: &EdgeDef) -> [u8; 16] {
    layers::revision(&stored_of(e), &serde_json::to_value(e).unwrap_or_default())
}

/// [`running_definition`] for a load: kept as it is when it can't be resolved.
pub fn refreshed(e: EdgeDef) -> EdgeDef {
    match running_definition(&e) {
        Ok(d) => d,
        Err(err) => {
            tracing::warn!(edge = %e.id, error = %err, "an edge's stored intent doesn't resolve; keeping its last settings");
            e
        }
    }
}

/// `GET edges/{id}/resolved` and `POST edge-drafts/resolve`: the intent, what it inherits from
/// the defaults, what it runs with, and where each setting comes from.
pub fn view(managed: &Value, stored: &Value) -> View {
    let mut stored = stored.clone();
    layers::prune_empty(&mut stored);
    let stored = &stored;
    let r = layers::resolve(&defaults(), None, stored);
    // What a read of the edge returns, where the intent resolves: the two never disagree.
    let resolved_effective = match resolve(managed, stored) {
        Ok((def, _)) => serde_json::to_value(&def).ok(),
        Err(_) => None,
    };
    View {
        stored: with_managed(stored, managed),
        inherited: r.inherited,
        effective: resolved_effective.unwrap_or_else(|| with_managed(&r.effective, managed)),
        provenance: r.provenance,
        chain: vec![
            Layer {
                layer: "defaults".into(),
                id: None,
                title: None,
            },
            Layer {
                layer: "edge".into(),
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

    fn body(settings: Value) -> Value {
        let mut b = json!({"id": "e1", "name": "e1", "key": "SHA256:x",
            "unifi": {"networks": [{"network": "lan", "destination": "enforce"}]}});
        b = layers::overlay(&b, &settings);
        b
    }

    #[test]
    fn what_an_edge_sets_overrides_the_defaults() {
        let (managed, stored) = split(&body(json!({})));
        let (e, r) = resolve(&managed, &stored).unwrap();
        assert_eq!(e.settings.overlay_budget_mib, 16);
        assert_eq!(r.provenance["overlay_budget_mib"].source, Source::Default);
        // Set here, it holds; an override equal to the inherited value too.
        let (managed, stored) = split(&body(
            json!({"overlay_budget_mib": 16, "cache": {"size_mib": 32}}),
        ));
        let (e, r) = resolve(&managed, &stored).unwrap();
        assert_eq!(r.provenance["overlay_budget_mib"].source, Source::Override);
        assert_eq!(
            r.provenance["overlay_budget_mib"].inherited_from,
            Some(Source::Default)
        );
        assert_eq!(e.settings.cache.size_mib, 32);
        assert_eq!(e.settings.cache.stale_ttl_s, 30);
    }

    #[test]
    fn host_fields_are_the_edge_s_own() {
        let (managed, stored) = split(&body(
            json!({"firewall": {"ack_wait_ms": 50}, "logging": {"retention_h": 12}}),
        ));
        assert!(layers::at(&stored, "unifi").is_none());
        assert!(layers::at(&stored, "logging.retention_h").is_none());
        assert_eq!(stored["firewall"], json!({"ack_wait_ms": 50}));
        assert!(stored.get("logging").is_none(), "{stored}");
        let (e, r) = resolve(&managed, &stored).unwrap();
        assert_eq!(e.settings.unifi.networks.len(), 1);
        assert_eq!(e.settings.firewall.ack_wait_ms, 50);
        assert_eq!(e.settings.logging.retention_h, 12);
        assert!(!r.provenance.contains_key("logging.retention_h"));
        assert!(!r.provenance.contains_key("unifi"));
    }

    #[test]
    fn unknown_settings_are_refused() {
        let (managed, _) = split(&body(json!({})));
        assert!(resolve(&managed, &json!({"bogus": 1})).is_err());
        assert!(resolve(&managed, &json!({"cache": {"bogus": 1}})).is_err());
        assert!(resolve(&managed, &json!({"cache": {"size_mib": "x"}})).is_err());
        assert!(resolve(&managed, &json!({"logging": {"query_waterfall": true}})).is_ok());
    }

    #[test]
    fn an_edge_without_an_intent_keeps_every_setting_it_holds() {
        let e = EdgeDef {
            id: "old".into(),
            ..EdgeDef::default()
        };
        let stored = stored_of(&e);
        assert_eq!(stored["cache"]["size_mib"], json!(8));
        assert!(stored.get("key").is_none() && stored.get("unifi").is_none());
        let v = view(&managed_of(&e), &stored);
        assert_eq!(v.provenance["cache.size_mib"].source, Source::Override);
        assert_eq!(v.chain.len(), 2);
    }
}
