//! The conversion of an event written the plain way, holding the whole document: what
//! [`event::convert`], which reads it as a stream, must give for a document of any order.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use jiff::Timestamp;
use serde_json::Value;

use crate::event::{Counts, Filter, clean, values};

fn int(v: &Value) -> Option<i64> {
    v.as_i64().or_else(|| v.as_str()?.trim().parse().ok())
}

fn truthy(v: &Value) -> bool {
    v.as_bool().unwrap_or(false)
        || v.as_i64().is_some_and(|n| n != 0)
        || matches!(v.as_str(), Some("1" | "true"))
}

fn second(v: &Value) -> Option<Timestamp> {
    int(v).and_then(|s| Timestamp::from_second(s).ok())
}

/// The list of `doc`, and what it counts.
pub fn convert(doc: &str, uuid: &str, filter: &Filter) -> (String, Counts) {
    let doc: Value = serde_json::from_str(doc).unwrap();
    let event = &doc["Event"];
    let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
    let mut all: Vec<(Value, bool)> = list(&event["Attribute"])
        .into_iter()
        .map(|a| (a, false))
        .collect();
    for o in list(&event["Object"]) {
        let deleted = truthy(&o["deleted"]);
        all.extend(list(&o["Attribute"]).into_iter().map(|a| (a, deleted)));
    }
    let mut counts = Counts::default();
    let mut lines: BTreeMap<String, Option<Timestamp>> = BTreeMap::new();
    for (a, deleted) in all {
        counts.attributes += 1;
        let kind = a["type"].as_str().unwrap_or_default();
        let cleaned = values(kind, a["value"].as_str().unwrap_or_default()).and_then(|vs| {
            let vs = vs
                .into_iter()
                .map(|(v, domain)| Some((clean(v, domain)?, domain)));
            vs.collect::<Option<Vec<_>>>()
        });
        let count = if deleted || truthy(&a["deleted"]) {
            &mut counts.deleted
        } else if !filter.types.iter().any(|t| t == kind) {
            &mut counts.other_type
        } else if filter.to_ids_only && !truthy(&a["to_ids"]) {
            &mut counts.not_ids
        } else if let Some(vs) = cleaned {
            let first_seen = a["first_seen"].as_str();
            let seen = first_seen
                .and_then(picket_provider_sdk::time::parse_rfc3339)
                .or_else(|| second(&a["timestamp"]))
                .or_else(|| second(&event["timestamp"]));
            for (v, domain) in vs {
                for line in [Some(v.clone()), domain.then(|| format!("*.{v}"))]
                    .into_iter()
                    .flatten()
                {
                    let at = lines.entry(line).or_insert(seen);
                    *at = [*at, seen].into_iter().flatten().min();
                }
            }
            &mut counts.kept
        } else {
            &mut counts.unreadable
        };
        *count += 1;
    }
    counts.lines = lines.len() as u64;
    let mut ordered: Vec<_> = lines.into_iter().map(|(l, t)| (t.is_none(), t, l)).collect();
    ordered.sort();
    let mut out = format!("# MISP event {uuid}, converted by picket\n");
    let mut current = None;
    for (_, t, line) in ordered {
        if current != Some(t) {
            let date = t.map_or("none".to_string(), |t| t.to_string());
            writeln!(out, "# picket-first-seen: {date}").unwrap();
            current = Some(t);
        }
        writeln!(out, "{line}").unwrap();
    }
    (out, counts)
}
