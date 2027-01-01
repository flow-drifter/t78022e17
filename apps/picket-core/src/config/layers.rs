//! Live defaults (#12, decision record 0220): what an object stores is its intent, the settings
//! the admin set and the preset it names; what it runs with is resolved from layers, every time
//! the configuration is read:
//!
//! 1. **Code defaults**, as this release ships them.
//! 2. **A preset**, where the object names one: only what the preset chooses.
//! 3. **The object's overrides**: what the admin set on it.
//!
//! A release that changes a default or a preset therefore changes every object that didn't set
//! that value itself, and never one that did.
//!
//! **Merge rules**, the same for every layer and every object that adopts them:
//!
//! - Objects merge key by key, at any depth: an override of `cache.block_ttl_s` leaves
//!   `cache.clean_ttl_s` inherited.
//! - Anything else is a leaf, replaced whole: strings, numbers, booleans, `null` and arrays (a
//!   list of servers, rules or bundles is one choice; it never merges item by item). A value of
//!   another JSON type replaces whatever was below it (a `dns` provider's `servers` as a list or
//!   as `{"group": …}` is one choice either way).
//! - A key that is missing inherits. A key that is present is an override, even when its value
//!   equals the inherited one, and `false`, `0`, `""`, `[]` and `null` are values like any other
//!   (`null` is not "reset"; `recheck.max_per_day: null` means no daily cap). Resetting a field
//!   removes its key.
//! - Identity, relationships, secret values, runtime state and computed values never come from
//!   a layer: each object adopting this names them as managed fields.
//! - An object can be declared a leaf at its path ([`resolve_with`]): a tagged union whose
//!   variants hold different fields (a feed provider's `trigger`), or fields that only make
//!   sense together (a feed's `modes.dns`: its `mode` and `expire_after`). It is replaced whole
//!   and has one provenance entry, so an override never mixes its fields with inherited ones.
//!
//! [`resolve`] gives the effective value, the inherited value (layers 1 and 2 only, what Reset
//! brings back) and each leaf's provenance; the UI shows it as "Default", "From preset …" or
//! "Set here", with the inherited value beside an override.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::Serialize;
use serde_json::{Map, Value};

/// Where a field's effective value comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    /// The release's code default.
    Default,
    /// The preset the object names.
    Preset,
    /// Set on the object itself.
    Override,
    /// Set by core, never inherited (identity, relationships, runtime state).
    Managed,
}

/// One field's provenance.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct Provenance {
    pub source: Source,
    /// The preset's id, when `source` is `preset`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
    /// What the field would be without the object's override (layers 1 and 2): the value Reset
    /// brings back. Left out where nothing is inherited.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inherited: Option<Value>,
    /// For an override: the layer `inherited` comes from (`default` or `preset`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inherited_from: Option<Source>,
    /// Where `inherited` sits, when the override replaced an ancestor of another type (a
    /// `dns` provider's `servers: {"group": …}` over the preset's server list: the entry for
    /// `config.servers.group` inherits the list at `config.servers`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inherited_path: Option<String>,
}

/// One layer of an object's chain, first to last.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct Layer {
    /// `defaults` (the release's code defaults), `preset` or the object's own overrides (`provider`, `upstream`, `profile`, …).
    pub layer: String,
    /// The preset's or the object's id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// The preset's title.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

/// The layers of a view: the code defaults, the preset it names (its id and title), and what the
/// object of this `id` sets itself, called `own`.
pub fn chain(preset: Option<(&String, &String)>, own: &str, id: Option<&Value>) -> Vec<Layer> {
    let layer = |layer: &str, id: Option<&str>, title: Option<&String>| Layer {
        layer: layer.into(),
        id: id.map(str::to_string),
        title: title.cloned(),
    };
    let mut chain = vec![layer("defaults", None, None)];
    chain.extend(preset.map(|(id, title)| layer("preset", Some(id), Some(title))));
    chain.push(layer(own, id.and_then(Value::as_str), None));
    chain
}

/// A definition as a body carries it, for [`split`] to take its managed fields or the rest from.
pub fn body(def: &impl Serialize) -> Value {
    serde_json::to_value(def).unwrap_or_else(|_| Value::Object(Map::new()))
}

/// A body's managed fields and its overrides (everything else). A body that isn't an object has
/// neither.
pub fn split(managed_keys: &[&str], body: &Value) -> (Map<String, Value>, Value) {
    let mut managed = Map::new();
    let mut stored = Map::new();
    if let Some(o) = body.as_object() {
        for (k, v) in o {
            if managed_keys.contains(&k.as_str()) {
                managed.insert(k.clone(), v.clone());
            } else {
                stored.insert(k.clone(), v.clone());
            }
        }
    }
    (managed, Value::Object(stored))
}

/// `v` with the managed fields set on it.
pub fn with_managed(v: &Value, managed: &Map<String, Value>) -> Value {
    let mut v = v.clone();
    if let Some(o) = v.as_object_mut() {
        for (k, x) in managed {
            o.insert(k.clone(), x.clone());
        }
    }
    v
}

/// `over` on top of `under` (module docs: objects key by key, anything else whole).
pub fn overlay(under: &Value, over: &Value) -> Value {
    overlay_at(under, over, "", &[])
}

/// [`overlay`] where each path of `leaves` is replaced whole.
fn overlay_at(under: &Value, over: &Value, prefix: &str, leaves: &[&str]) -> Value {
    if !prefix.is_empty() && leaves.contains(&prefix) {
        return over.clone();
    }
    match (under, over) {
        (Value::Object(u), Value::Object(o)) => {
            let mut out = u.clone();
            for (k, v) in o {
                let merged = match out.get(k) {
                    Some(below) => overlay_at(below, v, &join(prefix, k), leaves),
                    None => v.clone(),
                };
                out.insert(k.clone(), merged);
            }
            Value::Object(out)
        }
        (_, v) => v.clone(),
    }
}

fn join(prefix: &str, key: &str) -> String {
    let k = segment(key);
    if prefix.is_empty() {
        k
    } else {
        format!("{prefix}.{k}")
    }
}

/// A key as one segment of a dotted path: `~` as `~0` and `.` as `~1` (JSON Pointer's
/// escaping, with `.` for `/`), so a key holding a dot (an HTTP header such as `X.Api.Key`) is
/// one segment.
pub fn segment(key: &str) -> String {
    key.replace('~', "~0").replace('.', "~1")
}

/// The keys of a dotted path (see [`segment`]).
pub fn keys(path: &str) -> impl Iterator<Item = String> + '_ {
    path.split('.').map(|k| k.replace("~1", ".").replace("~0", "~"))
}

/// The value at a dotted path (see [`segment`]), if there is one.
pub fn at<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
    keys(path).try_fold(v, |cur, k| cur.as_object()?.get(&k))
}

/// The leaf paths of `v`, dotted (objects walked, anything else a leaf).
pub fn leaf_paths(v: &Value) -> Vec<String> {
    let mut out = Vec::new();
    leaves(v, "", &[], &mut out);
    out
}

/// `v` with the value at a dotted path set to `to`, or taken out when `to` is `None` (objects
/// along the path are made where `to` is set).
pub fn put(v: &mut Value, path: &str, to: Option<Value>) {
    let keys: Vec<String> = keys(path).collect();
    let Some((last, parents)) = keys.split_last() else {
        return;
    };
    let mut cur = v;
    for k in parents {
        if !cur.is_object() {
            if to.is_none() {
                return;
            }
            *cur = Value::Object(serde_json::Map::new());
        }
        let Some(o) = cur.as_object_mut() else { return };
        if to.is_none() && !o.contains_key(k) {
            return;
        }
        cur = o
            .entry(k.clone())
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
    }
    if !cur.is_object() {
        if to.is_none() {
            return;
        }
        *cur = Value::Object(serde_json::Map::new());
    }
    if let Some(o) = cur.as_object_mut() {
        match to {
            Some(x) => {
                o.insert(last.clone(), x);
            }
            None => {
                o.remove(last);
            }
        }
    }
}

/// True when `path` or one of its ancestors is set in `layer` (a leaf there covers everything
/// below it).
pub fn covers(layer: &Value, path: &str) -> bool {
    let mut cur = layer;
    for k in keys(path) {
        match cur {
            Value::Object(o) => match o.get(&k) {
                Some(next) => cur = next,
                None => return false,
            },
            // A leaf above the path: it replaced the whole subtree.
            _ => return true,
        }
    }
    true
}

/// The leaf paths of `v` (objects walked, anything else a leaf, and so is each path of
/// `declared`), dotted, under `prefix`.
fn leaves(v: &Value, prefix: &str, declared: &[&str], out: &mut Vec<String>) {
    match v {
        Value::Object(o) if !o.is_empty() && !declared.contains(&prefix) => {
            for (k, x) in o {
                leaves(x, &join(prefix, k), declared, out);
            }
        }
        _ if !prefix.is_empty() => out.push(prefix.to_string()),
        _ => {}
    }
}

/// A revision of an object's stored intent and effective definition together (#71): any change to
/// either, one that only sets a value equal to its default included, gives another.
pub fn revision(stored: &Value, effective: &Value) -> [u8; 16] {
    digest(&serde_json::json!([stored, effective]))
}

/// 16 bytes that tell `v` from any other value.
pub fn digest(v: &Value) -> [u8; 16] {
    let bytes = serde_json::to_vec(v).unwrap_or_default();
    let mut out = [0u8; 16];
    out.copy_from_slice(&blake3::hash(&bytes).as_bytes()[..16]);
    out
}

/// A revision as the API carries it: 32 lowercase hex digits.
pub fn revision_hex(r: [u8; 16]) -> String {
    r.iter().map(|b| format!("{b:02x}")).collect()
}

/// The revisions [`parse_revision`] is meant for, as the API's schema states them. The parser also
/// takes a `+` for the first digit of a pair, which core never writes.
pub const REVISION_PATTERN: &str = "^[0-9A-Fa-f]{32}$";

/// A revision the API sent back; `None` when it isn't one.
pub fn parse_revision(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// `v` without the empty objects it holds at any depth: an empty object sets nothing (#71), so an
/// intent that carries one (`"firewall": {}`) inherits the whole object, as one that leaves it out.
pub fn prune_empty(v: &mut Value) {
    if let Value::Object(o) = v {
        for x in o.values_mut() {
            prune_empty(x);
        }
        o.retain(|_, x| !x.as_object().is_some_and(Map::is_empty));
    }
}

/// A stored intent's first path outside `known`, at any depth down to a declared leaf (`leaves`:
/// its path and the keys it may hold), by dotted path: a field no release reads is refused
/// rather than stored.
pub fn unknown_path(
    stored: &Value,
    known: &Value,
    leaves: &[(&str, &[&str])],
    prefix: &str,
) -> Option<String> {
    let (Some(s), Some(k)) = (stored.as_object(), known.as_object()) else {
        return None;
    };
    for (key, v) in s {
        let path = join(prefix, key);
        if let Some((_, keys)) = leaves.iter().find(|(p, _)| *p == path) {
            if let Some(o) = v.as_object()
                && let Some(x) = o.keys().find(|x| !keys.contains(&x.as_str()))
            {
                return Some(join(&path, x));
            }
            continue;
        }
        match k.get(key) {
            None => return Some(path),
            Some(kv) if kv.is_object() => {
                if let Some(p) = unknown_path(v, kv, leaves, &path) {
                    return Some(p);
                }
            }
            Some(_) => {}
        }
    }
    None
}

/// An object resolved from its layers.
#[derive(Clone, Debug, PartialEq)]
pub struct Resolved {
    pub effective: Value,
    /// Layers 1 and 2 only.
    pub inherited: Value,
    /// Every leaf of `effective`, by dotted path.
    pub provenance: BTreeMap<String, Provenance>,
}

/// Resolves `defaults` ← `preset` (its id and its layer) ← `stored` (module docs). Every layer
/// is a JSON object of the inheritable fields only.
pub fn resolve(defaults: &Value, preset: Option<(&str, &Value)>, stored: &Value) -> Resolved {
    resolve_with(defaults, preset, stored, &[])
}

/// [`resolve`] with the objects at the dotted paths `leaves` declared leaves (module docs): each
/// is replaced whole, in the merge and in the provenance.
pub fn resolve_with(
    defaults: &Value,
    preset: Option<(&str, &Value)>,
    stored: &Value,
    leaf_paths: &[&str],
) -> Resolved {
    let empty = Value::Object(Map::new());
    let preset_layer = preset.map(|(_, v)| v).unwrap_or(&empty);
    let inherited = overlay_at(defaults, preset_layer, "", leaf_paths);
    let effective = overlay_at(&inherited, stored, "", leaf_paths);
    let mut paths = Vec::new();
    leaves(&effective, "", leaf_paths, &mut paths);
    let provenance = paths
        .into_iter()
        .map(|p| {
            // An override that replaced an inherited leaf higher up (another JSON type) inherits
            // that leaf.
            let (inherited_value, inherited_path) = match at(&inherited, &p) {
                Some(v) => (Some(v.clone()), None),
                None => {
                    let segments: Vec<&str> = p.split('.').collect();
                    (1..segments.len())
                        .rev()
                        .map(|n| segments[..n].join("."))
                        .find_map(|q| {
                            at(&inherited, &q)
                                .filter(|v| !v.is_object())
                                .map(|v| (v.clone(), q))
                        })
                        .map_or((None, None), |(v, q)| (Some(v), Some(q)))
                }
            };
            let prov = if covers(stored, &p) {
                let from_preset = preset.is_some() && covers(preset_layer, &p);
                Provenance {
                    source: Source::Override,
                    preset: from_preset
                        .then(|| preset.map(|(id, _)| id.to_string()))
                        .flatten(),
                    inherited_from: inherited_value.is_some().then_some(if from_preset {
                        Source::Preset
                    } else {
                        Source::Default
                    }),
                    inherited: inherited_value,
                    inherited_path,
                }
            } else if preset.is_some() && covers(preset_layer, &p) {
                Provenance {
                    source: Source::Preset,
                    preset: preset.map(|(id, _)| id.to_string()),
                    inherited: None,
                    inherited_from: None,
                    inherited_path: None,
                }
            } else {
                Provenance {
                    source: Source::Default,
                    preset: None,
                    inherited: None,
                    inherited_from: None,
                    inherited_path: None,
                }
            };
            (p, prov)
        })
        .collect();
    Resolved {
        effective,
        inherited,
        provenance,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn put_sets_and_takes_out_by_path() {
        let mut v = json!({"headers": {"A": "1", "X.Y": "2"}});
        put(&mut v, "headers.X~1Y", None);
        put(&mut v, "headers.B", Some(json!("3")));
        put(&mut v, "missing.C", None);
        put(&mut v, "new.D", Some(json!(4)));
        assert_eq!(v, json!({"headers": {"A": "1", "B": "3"}, "new": {"D": 4}}));
        assert_eq!(leaf_paths(&v), ["headers.A", "headers.B", "new.D"]);
    }

    #[test]
    fn nested_overrides_keep_their_siblings_inherited() {
        let defaults = json!({"cache": {"block_ttl_s": 86400, "clean_ttl_s": 21600}, "retries": true});
        let preset = json!({"config": {"servers": [1, 2], "rules": ["a"], "self_test": {"name": "x", "cron": "0 * * * *"}}});
        let stored = json!({"cache": {"clean_ttl_s": 60}, "config": {"self_test": {"name": "y"}}});
        let r = resolve(&defaults, Some(("quad9", &preset)), &stored);
        assert_eq!(
            r.effective["cache"],
            json!({"block_ttl_s": 86400, "clean_ttl_s": 60})
        );
        assert_eq!(
            r.effective["config"]["self_test"],
            json!({"name": "y", "cron": "0 * * * *"})
        );
        let p = |k: &str| r.provenance[k].clone();
        assert_eq!(p("cache.block_ttl_s").source, Source::Default);
        assert_eq!(p("cache.clean_ttl_s").source, Source::Override);
        assert_eq!(p("cache.clean_ttl_s").inherited, Some(json!(21600)));
        assert_eq!(p("cache.clean_ttl_s").inherited_from, Some(Source::Default));
        assert_eq!(p("config.self_test.name").inherited_from, Some(Source::Preset));
        assert_eq!(p("config.self_test.name").preset.as_deref(), Some("quad9"));
        assert_eq!(p("config.servers").source, Source::Preset);
        assert_eq!(p("config.servers").preset.as_deref(), Some("quad9"));
        assert_eq!(p("config.self_test.cron").source, Source::Preset);
        assert_eq!(p("config.self_test.name").source, Source::Override);
        assert_eq!(p("config.self_test.name").inherited, Some(json!("x")));
        assert_eq!(r.inherited["cache"]["clean_ttl_s"], 21600);
    }

    #[test]
    fn leaves_replace_whole_and_meaningful_values_stay_overrides() {
        let defaults =
            json!({"recheck": {"max_per_day": 100, "after": ["24h", "48h"]}, "retries": true, "n": 5});
        let preset = json!({"config": {"servers": [{"ip": "9.9.9.9"}], "transport": "dot"}});
        let stored = json!({
            "recheck": {"max_per_day": null, "after": []},
            "retries": false,
            "n": 5,
            "config": {"servers": {"group": "mine"}}
        });
        let r = resolve(&defaults, Some(("quad9", &preset)), &stored);
        assert_eq!(
            r.effective["recheck"]["max_per_day"],
            Value::Null,
            "null is a value"
        );
        assert_eq!(
            r.effective["recheck"]["after"],
            json!([]),
            "an empty list replaces"
        );
        assert_eq!(r.effective["retries"], false);
        assert_eq!(
            r.effective["config"]["servers"],
            json!({"group": "mine"}),
            "a group replaces the list whole"
        );
        assert_eq!(r.effective["config"]["transport"], "dot");
        assert_eq!(
            r.provenance["n"].source,
            Source::Override,
            "equal to the default, still set here"
        );
        assert_eq!(r.provenance["config.servers.group"].source, Source::Override);
        assert_eq!(
            r.provenance["config.servers.group"].inherited,
            Some(json!([{"ip": "9.9.9.9"}]))
        );
        assert_eq!(
            r.provenance["config.servers.group"].inherited_path.as_deref(),
            Some("config.servers")
        );
        assert_eq!(
            r.provenance["config.servers.group"].inherited_from,
            Some(Source::Preset)
        );
        assert_eq!(r.provenance["recheck.max_per_day"].inherited, Some(json!(100)));
        // A list over a group replaces it the other way too.
        let r = resolve(
            &json!({}),
            Some(("p", &json!({"servers": {"group": "g"}}))),
            &json!({"servers": [1]}),
        );
        assert_eq!(r.effective["servers"], json!([1]));
    }

    #[test]
    fn a_changed_default_or_preset_reaches_inherited_fields_only() {
        let stored = json!({"cache": {"clean_ttl_s": 60}});
        let v1 = resolve(
            &json!({"cache": {"block_ttl_s": 1, "clean_ttl_s": 2}}),
            Some(("p", &json!({"x": 1}))),
            &stored,
        );
        let v2 = resolve(
            &json!({"cache": {"block_ttl_s": 10, "clean_ttl_s": 20}}),
            Some(("p", &json!({"x": 2}))),
            &stored,
        );
        assert_eq!(v1.effective["cache"]["block_ttl_s"], 1);
        assert_eq!(
            v2.effective["cache"]["block_ttl_s"], 10,
            "the new release's default"
        );
        assert_eq!(v2.effective["x"], 2, "the new release's preset");
        assert_eq!(v2.effective["cache"]["clean_ttl_s"], 60, "the override stays");
    }

    /// A declared leaf (a tagged union, coupled fields) is replaced whole and has one provenance
    /// entry: an override never keeps an inherited field of another variant.
    #[test]
    fn declared_leaves_are_replaced_whole() {
        let defaults = json!({
            "trigger": {"kind": "dynamic", "min_interval": "2m"},
            "modes": {"dns": {"mode": "replace"}, "ip": {"mode": "replace"}}
        });
        let preset = json!({"trigger": {"kind": "cron", "cron": "0 * * * *", "min_interval": "5m"}});
        let stored = json!({"trigger": {"kind": "dynamic"}, "modes": {"dns": {"mode": "aggregate", "expire_after": "7d"}}});
        let leaves = ["trigger", "modes.dns", "modes.ip"];
        let r = resolve_with(&defaults, Some(("p", &preset)), &stored, &leaves);
        assert_eq!(
            r.effective["trigger"],
            json!({"kind": "dynamic"}),
            "no cron left over"
        );
        assert_eq!(r.inherited["trigger"]["kind"], "cron");
        assert_eq!(r.effective["modes"]["ip"], json!({"mode": "replace"}));
        assert_eq!(r.provenance["trigger"].source, Source::Override);
        assert_eq!(r.provenance["trigger"].inherited_from, Some(Source::Preset));
        assert_eq!(r.provenance["trigger"].inherited, Some(preset["trigger"].clone()));
        assert!(!r.provenance.contains_key("trigger.kind"));
        assert_eq!(r.provenance["modes.dns"].source, Source::Override);
        assert_eq!(r.provenance["modes.ip"].source, Source::Default);
        assert!(!r.provenance.contains_key("modes.dns.mode"));
        // Without the declaration the same layers merge key by key.
        let merged = resolve(&defaults, Some(("p", &preset)), &stored);
        assert_eq!(merged.effective["trigger"]["cron"], "0 * * * *");
    }

    #[test]
    fn keys_with_dots_are_one_segment() {
        let stored = json!({"config": {"headers": {"X.Api.Key": "${secret:k}", "a~b": "1"}}});
        let r = resolve(&json!({"config": {}}), None, &stored);
        assert_eq!(
            r.provenance["config.headers.X~1Api~1Key"].source,
            Source::Override
        );
        assert_eq!(r.provenance["config.headers.a~0b"].source, Source::Override);
        assert_eq!(
            at(&r.effective, "config.headers.X~1Api~1Key"),
            Some(&json!("${secret:k}"))
        );
    }
}
