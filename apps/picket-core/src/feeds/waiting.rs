//! `plugin_missing`: one alert for each plugin that can't run while enabled feed providers wait for it
//! ([`picket_download::Registry::waiting`]). It follows who waits without being raised again, also over
//! restarts, and ends when the plugin runs or no provider waits any more.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::Connection;
use serde_json::json;

use crate::alerts::{Alerts, Changes, RaiseSpec, Severity};
use crate::config::model::Model;
use crate::state::SharedState;

const KIND: &str = "plugin_missing";
/// Most providers an alert names.
const MOST: usize = 20;

pub(super) async fn update(state: &SharedState, model: &Model) {
    if let Err(e) = try_update(state, model).await {
        tracing::warn!(error = %format!("{e:#}"), "cannot update the alerts for missing plugins");
    }
}

async fn try_update(state: &SharedState, model: &Model) -> anyhow::Result<()> {
    let registry = state.feeds.registry();
    let mut waiting: BTreeMap<String, (String, Vec<serde_json::Value>)> = BTreeMap::new();
    for p in model.feed_providers.values().filter(|p| p.enabled) {
        if let Some(why) = registry.waiting(&p.module) {
            let (_, providers) = waiting.entry(p.module.clone()).or_insert((why, vec![]));
            providers.push(json!({"id": p.id, "name": p.name}));
        }
    }
    let unsettled = state.db.read(|c| Ok::<_, anyhow::Error>(unsettled(c)?)).await?;
    if waiting.is_empty() && unsettled.is_empty() {
        return Ok(());
    }
    let alerts = state.alerts.clone();
    let changes = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let mut changes = Changes::default();
            for key in unsettled {
                let module = key.split_once(':').map_or("", |(_, m)| m);
                if !waiting.contains_key(module) {
                    alerts.resolve_in(
                        &tx,
                        &key,
                        Some(&json!({"by": "nothing waits for the plugin"})),
                        &mut changes,
                    )?;
                }
            }
            for (module, (why, mut providers)) in waiting {
                let count = providers.len();
                providers.truncate(MOST);
                let title = match count {
                    1 => format!("Plugin {module} can't run: 1 feed provider waits for it"),
                    n => format!("Plugin {module} can't run: {n} feed providers wait for it"),
                };
                let details =
                    json!({"module": module, "reason": why, "count": count, "providers": providers});
                let spec = RaiseSpec::new(
                    KIND,
                    Severity::Warning,
                    format!("{KIND}:{module}"),
                    title,
                    details,
                );
                match Alerts::unsettled_in(&tx, &spec.dedupe_key)? {
                    Some(true) => {
                        alerts.refresh_open_in(&tx, &spec, &mut changes)?;
                    }
                    // Resolved by hand, and nothing has changed since.
                    Some(false) => {}
                    None => {
                        alerts.raise_in(&tx, &spec, &mut changes)?;
                    }
                }
            }
            tx.commit()?;
            alerts.committed(&changes);
            Ok::<_, anyhow::Error>(changes)
        })
        .await?;
    state.alerts.announce(changes);
    Ok(())
}

fn unsettled(c: &Connection) -> rusqlite::Result<BTreeSet<String>> {
    c.prepare("SELECT dedupe_key FROM alerts WHERE kind = ?1 AND (state = 'open' OR resolved_by_hand = 1)")?
        .query_map([KIND], |r| r.get(0))?
        .collect()
}
