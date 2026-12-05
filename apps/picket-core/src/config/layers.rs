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

/// `over` on top of `under` (module docs: objects key by key, anything else whole).
pub fn overlay(under: &Value, over: &Value) -> Value {
    match (under, over) {
        (Value::Object(u), Value::Object(o)) => {
            let mut out = u.clone();
            for (k, v) in o {
                let merged = match out.get(k) {
                    Some(below) => overlay(below, v),
                    None => v.clone(),
                };
                out.insert(k.clone(), merged);
            }
            Value::Object(out)
        }
        (_, v) => v.clone(),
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

/// True when `path` or one of its ancestors is set in `layer` (a leaf there covers everything
/// below it).
fn covers(layer: &Value, path: &str) -> bool {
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

/// The leaf paths of `v` (objects walked, anything else a leaf), dotted, under `prefix`.
fn leaves(v: &Value, prefix: &str, out: &mut Vec<String>) {
    match v {
        Value::Object(o) if !o.is_empty() => {
            for (k, x) in o {
                let k = segment(k);
                let p = if prefix.is_empty() {
                    k
                } else {
                    format!("{prefix}.{k}")
                };
                leaves(x, &p, out);
            }
        }
        _ if !prefix.is_empty() => out.push(prefix.to_string()),
        _ => {}
    }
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
    let empty = Value::Object(Map::new());
    let preset_layer = preset.map(|(_, v)| v).unwrap_or(&empty);
    let inherited = overlay(defaults, preset_layer);
    let effective = overlay(&inherited, stored);
    let mut paths = Vec::new();
    leaves(&effective, "", &mut paths);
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

/// `full` less what `inherited` already gives: the overrides a full object amounts to, for a
/// caller that sends every field. Not used to store a save (a sent field is an override even
/// when it equals the inherited value); used where a full object must be told apart from its
/// defaults, such as the materialised rows of an earlier release.
pub fn difference(inherited: &Value, full: &Value) -> Option<Value> {
    match (inherited, full) {
        (Value::Object(i), Value::Object(f)) => {
            let mut out = Map::new();
            for (k, v) in f {
                match i.get(k) {
                    Some(iv) => {
                        if let Some(d) = difference(iv, v) {
                            out.insert(k.clone(), d);
                        }
                    }
                    None => {
                        out.insert(k.clone(), v.clone());
                    }
                }
            }
            (!out.is_empty()).then_some(Value::Object(out))
        }
        (i, f) => (i != f).then(|| f.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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

    #[test]
    fn difference_is_what_differs() {
        let inherited = json!({"a": 1, "b": {"c": 2, "d": [1]}});
        assert_eq!(difference(&inherited, &inherited), None);
        assert_eq!(
            difference(&inherited, &json!({"a": 1, "b": {"c": 3, "d": [1]}, "e": null})),
            Some(json!({"b": {"c": 3}, "e": null}))
        );
    }
}
