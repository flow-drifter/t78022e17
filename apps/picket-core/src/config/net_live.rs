//! Upstreams and upstream groups with live defaults (#12, decision record 0220): like lookup
//! providers ([`super::live`]), each stores its intent and core resolves it on every read from
//! this release's code defaults, the preset it names ([`super::presets`]) and its overrides.
//!
//! - **Managed** fields never inherit: `id`, `name`, `preset` (the reference itself), and the
//!   read-only `owner` (an upstream) and `members` (a group).
//! - **Code defaults**: `UpstreamDef`'s and `UpstreamGroupDef`'s defaults.
//! - **Preset**: an upstream preset sets the endpoint (`protocol`, `ip`, `port`, `tls_host`,
//!   `path`, `operator`); a group preset sets `strategy` and `optimistic`, and gives the group
//!   its members.
//! - **Members** of a group preset are owned by the group: upstreams `<group>--<slot>`, each
//!   built from its upstream preset with no overrides of its own. They are never stored: every
//!   read builds them again from the group ([`add_owned`]), so a release that changes a
//!   service's addresses changes them, and an export carries the group's intent only. The group
//!   leaves a member out by its slot (`exclude`), and adds its own upstreams (`upstreams` in
//!   what it stores). Its effective `upstreams` are its members first, then its own.
//! - **Overrides**: anything else it stores. Every field is a leaf.
//! - **Route** (#66): a group's `proxy` is an override like any other: left out, it inherits
//!   the code default (direct); stored `null` is an explicit direct route; a proxy id names
//!   one. No preset sets it.

use serde_json::{Map, Value, json};

use super::layers::{self, Resolved};
use super::live::{Layer, View};
use super::model::{Model, UpstreamDef, UpstreamGroupDef};
use super::presets;

/// What kind of entity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Upstream,
    Group,
}

impl Kind {
    fn managed(self) -> &'static [&'static str] {
        match self {
            Self::Upstream => &["id", "name", "preset", "owner", "proxy"],
            Self::Group => &["id", "name", "preset", "members", "system"],
        }
    }

    /// Read-only fields: a body may carry them back from a read; a save never stores them.
    fn is_read_only(self, k: &str) -> bool {
        match self {
            Self::Upstream => k == "owner",
            Self::Group => k == "members" || k == "system",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Upstream => "upstream",
            Self::Group => "group",
        }
    }
}

/// The code defaults (layer 1).
pub fn defaults(kind: Kind) -> Value {
    let mut v = match kind {
        Kind::Upstream => serde_json::to_value(UpstreamDef::default()),
        Kind::Group => serde_json::to_value(UpstreamGroupDef::default()),
    }
    .unwrap_or_else(|_| json!({}));
    if let Some(o) = v.as_object_mut() {
        for k in kind.managed() {
            o.remove(*k);
        }
    }
    v
}

/// The preset an upstream or a group names, built by this release.
#[derive(Clone, Debug, PartialEq)]
pub struct PresetLayer {
    pub id: String,
    pub title: String,
    pub layer: Value,
    /// A group preset's members.
    pub members: Vec<presets::Member>,
}

/// Builds the preset `preset` (`{"id", "params"}`) names: `Ok(None)` when it names none, an
/// error when there is no such preset or its parameters don't build.
pub fn preset_layer(kind: Kind, preset: Option<&Value>) -> Result<Option<PresetLayer>, String> {
    let Some(p) = preset.filter(|p| !p.is_null()) else {
        return Ok(None);
    };
    super::live::preset_shape(p)?;
    let id = p
        .get("id")
        .and_then(Value::as_str)
        .ok_or("preset: {\"id\": …, \"params\": …}")?;
    let params = p.get("params").cloned().unwrap_or(Value::Null);
    let msg = |e: anyhow::Error| crate::util::sanitize_for_message(&format!("{e:#}"), 300);
    match kind {
        Kind::Upstream => presets::build_upstream(id, &params).map(|b| PresetLayer {
            id: id.to_string(),
            title: b.title,
            layer: b.layer,
            members: vec![],
        }),
        Kind::Group => presets::build_group(id, &params).map(|b| PresetLayer {
            id: id.to_string(),
            title: b.title,
            layer: b.layer,
            members: b.members,
        }),
    }
    .map(Some)
    .map_err(|e| format!("preset {id:?}: {}", msg(e)))
}

/// Canonical lowercase operator identity, trimmed of leading and trailing whitespace.
pub fn normalize_operator(s: &str) -> String {
    s.trim().to_ascii_lowercase()
}

fn normalize_upstream_stored(stored: &Value) -> Value {
    let mut stored = stored.clone();
    if let Some(o) = stored.as_object_mut()
        && let Some(Value::String(op)) = o.get_mut("operator")
    {
        *op = normalize_operator(op);
    }
    stored
}

/// A body's managed fields and its overrides; read-only fields are dropped.
pub fn split(kind: Kind, body: &Value) -> (Map<String, Value>, Value) {
    let mut managed = Map::new();
    let mut stored = Map::new();
    if let Some(o) = body.as_object() {
        for (k, v) in o {
            if kind.is_read_only(k) {
                continue;
            }
            if kind.managed().contains(&k.as_str()) {
                managed.insert(k.clone(), v.clone());
            } else if kind == Kind::Upstream && k == "operator" {
                let normalized = match v {
                    Value::String(op) => Value::String(normalize_operator(op)),
                    other => other.clone(),
                };
                stored.insert(k.clone(), normalized);
            } else {
                stored.insert(k.clone(), v.clone());
            }
        }
    }
    (managed, Value::Object(stored))
}

fn unknown_field(stored: &Value, defaults: &Value) -> Option<String> {
    let (Some(s), Some(d)) = (stored.as_object(), defaults.as_object()) else {
        return None;
    };
    s.keys().find(|k| !d.contains_key(*k)).cloned()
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

fn layered(
    kind: Kind,
    managed: &Map<String, Value>,
    stored: &Value,
) -> Result<(Resolved, Option<PresetLayer>), String> {
    let defaults = defaults(kind);
    if !stored.is_object() {
        return Err(format!("{}: the stored intent can't be read", kind.label()));
    }
    if let Some(k) = unknown_field(stored, &defaults) {
        return Err(format!("{}: unknown field {k:?}", kind.label()));
    }
    // A preset that is named but doesn't build is left out here, so a save gets validation's
    // full report (`bad_preset`); `resolve_definition` refuses it.
    let preset = preset_layer(kind, managed.get("preset")).ok().flatten();
    let r = layers::resolve(
        &defaults,
        preset.as_ref().map(|p| (p.id.as_str(), &p.layer)),
        stored,
    );
    Ok((r, preset))
}

/// Resolves an upstream from its managed fields and stored overrides.
pub fn resolve_upstream(
    managed: &Map<String, Value>,
    stored: &Value,
) -> Result<(UpstreamDef, Resolved, Option<PresetLayer>), String> {
    let stored = normalize_upstream_stored(stored);
    let (r, preset) = layered(Kind::Upstream, managed, &stored)?;
    let mut def: UpstreamDef =
        serde_json::from_value(with_managed(&r.effective, managed)).map_err(|e| format!("upstream: {e}"))?;
    if let Some(op) = &mut def.operator {
        *op = normalize_operator(op);
    }
    def.stored = Some(stored);
    Ok((def, r, preset))
}

/// The ids of the members a group's preset gives it (its slots it doesn't exclude), in order.
fn member_ids(id: &str, preset: Option<&PresetLayer>, exclude: &[String]) -> Vec<String> {
    preset
        .map(|p| {
            p.members
                .iter()
                .filter(|m| !exclude.contains(&m.slot))
                .map(|m| presets::owned_id(id, &m.slot))
                .collect()
        })
        .unwrap_or_default()
}

/// Resolves a group from its managed fields and stored overrides: its effective `upstreams` are
/// its preset's members (those it doesn't exclude), then its own.
pub fn resolve_group(
    managed: &Map<String, Value>,
    stored: &Value,
) -> Result<(UpstreamGroupDef, Resolved, Option<PresetLayer>), String> {
    let (r, preset) = layered(Kind::Group, managed, stored)?;
    let mut def: UpstreamGroupDef = serde_json::from_value(with_managed(&r.effective, managed))
        .map_err(|e| format!("upstream group: {e}"))?;
    def.members = member_ids(&def.id, preset.as_ref(), &def.exclude);
    let own = std::mem::take(&mut def.upstreams);
    def.upstreams = def.members.iter().cloned().chain(own).collect();
    def.system = super::system::is_system(super::model::EntityKind::UpstreamGroup, &def.id);
    def.stored = Some(stored.clone());
    Ok((def, r, preset))
}

/// The upstream a group preset's member is: built from its upstream preset, owned by the group.
fn build_member(group: &str, m: &presets::Member) -> Option<UpstreamDef> {
    let name = presets::build_upstream(m.preset["id"].as_str()?, &m.preset["params"])
        .ok()?
        .name;
    let mut managed = Map::new();
    managed.insert("id".into(), json!(presets::owned_id(group, &m.slot)));
    managed.insert("name".into(), json!(name));
    managed.insert("preset".into(), m.preset.clone());
    managed.insert("owner".into(), json!(group));
    resolve_upstream(&managed, &json!({})).ok().map(|(u, _, _)| u)
}

/// The members a group owns, built from its preset: none when it names none; the members last
/// built (stored with the group) when this release can't build it, as the group keeps its last
/// definition ([`refreshed_group`]), so a preset-only group keeps serving.
pub fn owned(g: &UpstreamGroupDef) -> Vec<UpstreamDef> {
    // A group whose intent can't be read keeps its last definition whole, members included
    // (its row isn't rewritten, so members built now would never become its fallback).
    if matches!(g.stored, Some(Value::String(_))) {
        return g.owned_last.clone();
    }
    let p = match preset_layer(Kind::Group, g.preset.as_ref()) {
        Ok(Some(p)) => p,
        Ok(None) => return vec![],
        Err(_) => return g.owned_last.clone(),
    };
    p.members
        .iter()
        .filter(|m| !g.exclude.contains(&m.slot))
        .filter_map(|m| build_member(&g.id, m))
        .collect()
}

/// Puts every group's owned members into `m.upstreams`, in place of any it held (module docs).
pub fn add_owned(m: &mut Model) {
    m.upstreams.retain(|_, u| u.owner.is_none());
    let owned: Vec<UpstreamDef> = m.upstream_groups.values().flat_map(owned).collect();
    for u in owned {
        m.upstreams.insert(u.id.clone(), u);
    }
}

fn managed_of(kind: Kind, v: &Value) -> Map<String, Value> {
    let mut out = Map::new();
    if let Some(o) = v.as_object() {
        for k in kind.managed() {
            if !kind.is_read_only(k)
                && let Some(x) = o.get(*k)
            {
                out.insert((*k).to_string(), x.clone());
            }
        }
    }
    out
}

/// An upstream's managed fields, as a body carries them.
pub fn managed_of_upstream(u: &UpstreamDef) -> Map<String, Value> {
    managed_of(
        Kind::Upstream,
        &serde_json::to_value(u).unwrap_or_else(|_| json!({})),
    )
}

/// A group's managed fields, as a body carries them.
pub fn managed_of_group(g: &UpstreamGroupDef) -> Map<String, Value> {
    managed_of(
        Kind::Group,
        &serde_json::to_value(g).unwrap_or_else(|_| json!({})),
    )
}

/// An upstream's stored overrides: its intent, else every inheritable field it holds.
pub fn stored_of_upstream(u: &UpstreamDef) -> Value {
    if let Some(s) = &u.stored {
        return normalize_upstream_stored(s);
    }
    split(
        Kind::Upstream,
        &serde_json::to_value(u).unwrap_or_else(|_| json!({})),
    )
    .1
}

/// A group's stored overrides: its intent, else every inheritable field it holds (its own
/// upstreams: the members its preset gives it left out).
pub fn stored_of_group(g: &UpstreamGroupDef) -> Value {
    if let Some(s) = &g.stored {
        return s.clone();
    }
    let mut v = split(
        Kind::Group,
        &serde_json::to_value(g).unwrap_or_else(|_| json!({})),
    )
    .1;
    if let Some(o) = v.as_object_mut() {
        let own: Vec<&String> = g.upstreams.iter().filter(|u| !g.members.contains(u)).collect();
        o.insert("upstreams".into(), json!(own));
    }
    v
}

/// The upstream resolved from its intent with this release's defaults and presets; an error when
/// its preset doesn't build.
pub fn resolve_upstream_definition(u: &UpstreamDef) -> Result<UpstreamDef, String> {
    preset_layer(Kind::Upstream, u.preset.as_ref())?;
    resolve_upstream(&managed_of_upstream(u), &stored_of_upstream(u)).map(|(d, _, _)| d)
}

/// The group resolved from its intent; an error when its preset doesn't build.
pub fn resolve_group_definition(g: &UpstreamGroupDef) -> Result<UpstreamGroupDef, String> {
    preset_layer(Kind::Group, g.preset.as_ref())?;
    resolve_group(&managed_of_group(g), &stored_of_group(g)).map(|(d, _, _)| d)
}

/// [`resolve_upstream_definition`] for a load: kept as it is when it can't be resolved.
pub fn refreshed_upstream(u: UpstreamDef) -> UpstreamDef {
    match resolve_upstream_definition(&u) {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(upstream = %u.id, error = %e, "an upstream's stored intent doesn't resolve; keeping its last definition");
            u
        }
    }
}

/// [`resolve_group_definition`] for a load: kept as it is when it can't be resolved.
pub fn refreshed_group(g: UpstreamGroupDef) -> UpstreamGroupDef {
    match resolve_group_definition(&g) {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(group = %g.id, error = %e, "an upstream group's stored intent doesn't resolve; keeping its last definition");
            g
        }
    }
}

/// `GET upstreams/{id}/resolved`, `GET upstream-groups/{id}/resolved` and the draft forms: the
/// intent, what it inherits, what it runs with, and where each field comes from.
pub fn view(kind: Kind, managed: &Map<String, Value>, stored: &Value) -> View {
    let stored = if kind == Kind::Upstream {
        normalize_upstream_stored(stored)
    } else {
        stored.clone()
    };
    let (preset, preset_problem) = match preset_layer(kind, managed.get("preset")) {
        Ok(p) => (p, None),
        Err(e) => (None, Some(e)),
    };
    let r = layers::resolve(
        &defaults(kind),
        preset.as_ref().map(|p| (p.id.as_str(), &p.layer)),
        &stored,
    );
    let mut effective = with_managed(&r.effective, managed);
    if kind == Kind::Group {
        let id = managed.get("id").and_then(Value::as_str).unwrap_or_default();
        let exclude: Vec<String> = effective
            .get("exclude")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let members = member_ids(id, preset.as_ref(), &exclude);
        let own: Vec<Value> = effective
            .get("upstreams")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        // Every member the preset gives, the ones left out included, with what each is, so a
        // form describes them without knowing how presets name their slots.
        let preset_members: Vec<Value> = preset
            .iter()
            .flat_map(|p| p.members.iter())
            .map(|m| {
                json!({
                    "slot": m.slot,
                    "id": presets::owned_id(id, &m.slot),
                    "preset": m.preset,
                    "left_out": exclude.contains(&m.slot),
                    "upstream": build_member(id, m),
                })
            })
            .collect();
        if let Some(o) = effective.as_object_mut() {
            let all: Vec<Value> = members.iter().map(|m| json!(m)).chain(own).collect();
            o.insert("upstreams".into(), Value::Array(all));
            o.insert("members".into(), json!(members));
            o.insert(
                "system".into(),
                json!(super::system::is_system(
                    super::model::EntityKind::UpstreamGroup,
                    id
                )),
            );
            o.insert("preset_members".into(), Value::Array(preset_members));
        }
    }
    let mut chain = vec![Layer {
        layer: "defaults".into(),
        id: None,
        title: None,
    }];
    if let Some(p) = &preset {
        chain.push(Layer {
            layer: "preset".into(),
            id: Some(p.id.clone()),
            title: Some(p.title.clone()),
        });
    }
    chain.push(Layer {
        layer: kind.label().into(),
        id: managed.get("id").and_then(Value::as_str).map(str::to_string),
        title: None,
    });
    View {
        stored: with_managed(&stored, managed),
        inherited: r.inherited,
        effective,
        provenance: r.provenance,
        chain,
        preset_problem,
        revision: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn managed(id: &str, preset: Value) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("id".into(), json!(id));
        m.insert("name".into(), json!(id));
        m.insert("preset".into(), preset);
        m
    }

    #[test]
    fn an_upstream_inherits_its_preset_and_keeps_its_overrides() {
        let (u, r, p) = resolve_upstream(
            &managed("q9", json!({"id": "quad9", "params": {"address": "v4b"}})),
            &json!({"port": 8853}),
        )
        .unwrap();
        assert_eq!(p.unwrap().id, "quad9");
        assert_eq!(u.ip.to_string(), "149.112.112.112");
        assert_eq!(u.tls_host.as_deref(), Some("dns.quad9.net"));
        assert_eq!(u.operator.as_deref(), Some("quad9"));
        assert_eq!(u.port, 8853);
        assert_eq!(r.provenance["port"].source, layers::Source::Override);
        assert_eq!(r.provenance["ip"].source, layers::Source::Preset);
        assert!(resolve_upstream(&managed("x", Value::Null), &json!({"bogus": 1})).is_err());
    }

    #[test]
    fn a_group_preset_gives_members_and_keeps_its_own_upstreams() {
        let (g, _, _) = resolve_group(
            &managed("q9", json!({"id": "quad9", "params": {"transport": "doh"}})),
            &json!({"exclude": ["v6a", "v6b"], "upstreams": ["mine"], "strategy": "failover"}),
        )
        .unwrap();
        assert_eq!(g.members, ["q9--v4a", "q9--v4b"]);
        assert_eq!(g.upstreams, ["q9--v4a", "q9--v4b", "mine"]);
        let owned = owned(&g);
        assert_eq!(owned.len(), 2);
        assert_eq!(owned[0].owner.as_deref(), Some("q9"));
        assert_eq!(owned[0].path.as_deref(), Some("/dns-query"));
        assert_eq!(owned[0].name, "Quad9 DoH 9.9.9.9");
        assert_eq!(
            stored_of_group(&UpstreamGroupDef {
                stored: None,
                ..g.clone()
            })["upstreams"],
            json!(["mine"])
        );
        // A group without a preset is its own upstreams, as before.
        let (plain, _, _) =
            resolve_group(&managed("lan", Value::Null), &json!({"upstreams": ["a", "b"]})).unwrap();
        assert_eq!(plain.upstreams, ["a", "b"]);
        assert!(plain.members.is_empty());
        // Read-only fields a body carries back are dropped.
        let (m, s) = split(
            Kind::Group,
            &json!({"id": "g", "members": ["x"], "system": true, "upstreams": []}),
        );
        assert!(!m.contains_key("members") && s.get("members").is_none());
        assert!(!m.contains_key("system") && s.get("system").is_none());
        assert!(!plain.system);
        let (sys_cf, _, _) = resolve_group(
            &managed("cloudflare-security", json!({"id": "cloudflare-security"})),
            &json!({}),
        )
        .unwrap();
        assert!(sys_cf.system);
        let sys_view = view(
            Kind::Group,
            &managed("cloudflare", json!({"id": "cloudflare"})),
            &json!({}),
        );
        assert_eq!(sys_view.effective["system"], json!(true));
    }

    /// A group whose intent can't be read keeps the members it last had, even while its preset
    /// still builds: its row isn't rewritten, so members built now would never be its fallback.
    #[test]
    fn an_unreadable_intent_keeps_the_last_members() {
        let (g, _, _) = resolve_group(&managed("q9", json!({"id": "quad9"})), &json!({})).unwrap();
        let last = UpstreamDef {
            id: "q9--v4a".into(),
            ip: "192.0.2.9".parse().unwrap(),
            owner: Some("q9".into()),
            ..UpstreamDef::default()
        };
        let frozen = UpstreamGroupDef {
            stored: Some(Value::String("{broken".into())),
            owned_last: vec![last.clone()],
            ..g.clone()
        };
        assert_eq!(owned(&frozen), vec![last]);
        assert_eq!(owned(&g).len(), 4, "a readable intent builds from its preset");
    }

    #[test]
    fn a_view_shows_members_and_the_chain() {
        let v = view(
            Kind::Group,
            &managed("cf", json!({"id": "cloudflare"})),
            &json!({"exclude": ["doh-v4a"]}),
        );
        assert_eq!(v.chain.len(), 3);
        assert_eq!(v.effective["members"].as_array().unwrap().len(), 4);
        assert_eq!(v.effective["upstreams"][0], "cf--dot-v4a");
        // Every member the preset gives, the one left out marked, with what each is.
        let pm = v.effective["preset_members"].as_array().unwrap();
        assert_eq!(pm.len(), 5);
        assert_eq!(pm[4]["slot"], "doh-v4a");
        assert_eq!(pm[4]["left_out"], true);
        assert_eq!(pm[4]["upstream"]["path"], "/dns-query");
        assert_eq!(pm[0]["upstream"]["owner"], "cf");
        let bad = view(Kind::Upstream, &managed("x", json!({"id": "nope"})), &json!({}));
        assert!(bad.preset_problem.is_some());
    }
}
