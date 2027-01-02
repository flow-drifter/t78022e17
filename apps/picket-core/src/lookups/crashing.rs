//! `plugin_crashing`: one alert for each lookup plugin that crashes so often that Picket asks it nothing most of
//! the time ([`Plugin::held_back`]). One that crashes before it answers
//! anything is told as `lookup_provider_down`, so the two never open for the same plugin at once.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use picket_lookup::LookupModule as _;
use picket_lookup::plugin::{Plugin, Unasked};
use rusqlite::Connection;
use serde_json::json;

use crate::alerts::{RaiseSpec, Severity};
use crate::config::model::{LookupProviderDef, Model};
use crate::state::AppState;

const KIND: &str = "plugin_crashing";
/// Most providers an alert names.
const MOST: usize = 20;

/// The modules with an alert that is open (true), or was resolved by hand and can come back.
pub(super) fn unsettled(c: &Connection) -> rusqlite::Result<BTreeMap<String, bool>> {
    c.prepare(
        "SELECT substr(dedupe_key, length(kind) + 2), state = 'open' FROM alerts
         WHERE kind = ?1 AND (state = 'open' OR resolved_by_hand = 1)",
    )?
    .query_map([KIND], |r| Ok((r.get(0)?, r.get(1)?)))?
    .collect()
}

/// Raises and resolves the alerts. `queued` has the lookups that wait, by provider. Returns the modules whose
/// alert is open.
pub(super) async fn update(
    state: &AppState,
    model: &Model,
    unsettled: &BTreeMap<String, bool>,
    queued: &HashMap<String, i64>,
    now: Timestamp,
) -> BTreeSet<String> {
    let mut using: BTreeMap<&str, Vec<&LookupProviderDef>> = BTreeMap::new();
    for p in model.lookup_providers.values() {
        using.entry(&p.module).or_default().push(p);
    }
    // Nobody waits for these any more.
    for module in unsettled.keys() {
        using.entry(module).or_default();
    }
    let mut open = BTreeSet::new();
    for (module, providers) in using {
        let plugin = state.config.modules.lookups.plugin(module);
        let held = plugin.filter(|_| !providers.is_empty());
        let Some((plugin, crashes)) = held.and_then(|p| p.held_back().map(|crashes| (p, crashes))) else {
            if unsettled.contains_key(module) {
                let cleared = json!({"cleared": crate::util::ts(&now)});
                let key = format!("{KIND}:{module}");
                if let Err(e) = state.alerts.resolve(&key, Some(cleared)).await {
                    tracing::debug!(error = %e, "resolving plugin_crashing failed");
                }
            }
            continue;
        };
        // `lookup_provider_down` holds for a while after the plugin's first answer.
        let is_down = |p: &&LookupProviderDef| state.lookups.runtime(&p.id).down_since.is_some();
        let told = plugin.failing().is_some() || providers.iter().all(is_down);
        if told && unsettled.get(module) != Some(&true) {
            continue;
        }
        let spec = alert(module, &plugin, crashes, &providers, queued, now);
        // An open alert is written again when its title changes: after a crash, not at each sample.
        match state.alerts.condition(spec, Some(now), Duration::ZERO, now).await {
            Ok(true) => {
                open.insert(module.to_owned());
            }
            Ok(false) => {}
            Err(e) => tracing::debug!(error = %e, "plugin_crashing check failed"),
        }
    }
    open
}

fn alert(
    module: &str,
    plugin: &Plugin,
    crashes: u32,
    providers: &[&LookupProviderDef],
    queued: &HashMap<String, i64>,
    now: Timestamp,
) -> RaiseSpec {
    let asked_again_at = match plugin.unasked() {
        Some(Unasked::Paused { until }) => {
            let left = until.saturating_duration_since(tokio::time::Instant::now());
            SignedDuration::try_from(left)
                .ok()
                .map(|left| crate::util::ts(&(now + left)))
        }
        _ => None,
    };
    let named: Vec<_> = providers
        .iter()
        .take(MOST)
        .map(|p| json!({"id": p.id, "name": p.name}))
        .collect();
    let waiting: i64 = providers.iter().filter_map(|p| queued.get(&p.id)).sum();
    // Neither why it crashed nor its log: they can hold names that people looked up.
    let details = json!({
        "module": module,
        "crashes": crashes,
        "count": providers.len(),
        "providers": named,
        "lookups_waiting": waiting,
        "asked_again_at": asked_again_at,
        "steps": [
            "After each crash Picket waits 5 minutes before it asks the plugin again. Until then new names aren't looked up with its providers.",
            "Look for the cause in the plugin's log in Diagnostics.",
            "Upload a version of the plugin that doesn't crash, or switch the plugin off until there is one.",
        ],
    });
    let label = plugin.display_name().unwrap_or(module);
    let wait = match providers.len() {
        1 => "1 lookup provider waits for it".to_owned(),
        n => format!("{n} lookup providers wait for it"),
    };
    let title = format!("Plugin {label} has crashed {crashes} times: {wait}");
    RaiseSpec::new(
        KIND,
        Severity::Warning,
        format!("{KIND}:{module}"),
        title,
        details,
    )
}
