//! `plugin_missing`: one alert for each plugin that can't run while enabled feed providers or lookup providers wait
//! for it ([`picket_download::Registry::waiting`], [`picket_lookup::Registry::waiting`]). It follows who waits without being raised again, also over
//! restarts, and ends when the plugin runs or no provider waits any more.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, OptionalExtension as _, params};
use serde_json::json;

use crate::alerts::{Alerts, Changes, RaiseSpec, Severity};
use crate::state::SharedState;

const KIND: &str = "plugin_missing";
/// Most providers an alert names.
const MOST: usize = 20;

pub async fn update(state: &SharedState) {
    if let Err(e) = try_update(state).await {
        tracing::warn!(error = %format!("{e:#}"), "cannot update the alerts for missing plugins");
    }
}

struct Waits {
    why: String,
    /// The module's name for people, or its id.
    label: String,
    /// `feed` or `lookup`.
    kind: &'static str,
    providers: Vec<serde_json::Value>,
}

async fn try_update(state: &SharedState) -> anyhow::Result<()> {
    let (using, off, mut quiet, unsettled) = state
        .db
        .read(|c| {
            let mut st = c.prepare(
                "SELECT 'download', module, id, name FROM feed_providers WHERE enabled
                 UNION ALL SELECT 'lookup', module, id, name FROM lookup_providers",
            )?;
            let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
            let using = rows.collect::<rusqlite::Result<Vec<(String, String, String, String)>>>()?;
            // Somebody chose that, so nobody has to be told.
            let off = crate::modules::plugins::are_off(c)?;
            let quiet = if off.is_empty() { vec![] } else { failing(c)? };
            Ok::<_, anyhow::Error>((using, off, quiet, unsettled(c)?))
        })
        .await?;
    let modules = &state.config.modules;
    let mut waiting: BTreeMap<String, Waits> = BTreeMap::new();
    // Nothing checks the providers of a plugin that is off, so nothing else would end what is said of their checks.
    let waits_off = |kind: &str, module: &str| {
        off.get(module).is_some_and(|k| k.name() == kind)
            && (modules.downloads.waiting(module).is_some() || modules.lookups.waiting(module).is_some())
    };
    let silent: BTreeSet<(&str, &str)> = using
        .iter()
        .filter(|(kind, module, ..)| waits_off(kind, module))
        .map(|(kind, _, id, _)| (kind.as_str(), id.as_str()))
        .collect();
    quiet.retain(|(_, kind, provider)| silent.contains(&(kind.as_str(), provider.as_str())));
    for (kind, module, id, name) in &using {
        if waits_off(kind, module) {
            continue;
        }
        let (module, id, name) = (module.clone(), id, name);
        let (why, kind) = match (
            modules.downloads.waiting(&module),
            modules.lookups.waiting(&module),
        ) {
            (Some(why), _) => (why, "feed"),
            (None, Some(why)) => (why, "lookup"),
            (None, None) => continue,
        };
        let download = modules.downloads.get(&module);
        let lookup = modules.lookups.get(&module);
        let label = (download.as_ref().and_then(|m| m.display_name()))
            .or(lookup.as_ref().and_then(|m| m.display_name()))
            .unwrap_or(&module)
            .to_owned();
        let waits = waiting.entry(module).or_insert(Waits {
            label,
            why,
            kind,
            providers: vec![],
        });
        waits.providers.push(json!({"id": id, "name": name}));
    }
    if waiting.is_empty() && unsettled.is_empty() && quiet.is_empty() {
        return Ok(());
    }
    let alerts = state.alerts.clone();
    let changes = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let mut changes = Changes::default();
            for (key, ..) in quiet {
                let by = json!({"by": "the plugin is switched off"});
                alerts.resolve_in(&tx, &key, Some(&by), &mut changes)?;
            }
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
            for (module, waits) in waiting {
                let Waits {
                    label,
                    why,
                    kind,
                    mut providers,
                } = waits;
                let count = providers.len();
                providers.truncate(MOST);
                let title = match count {
                    1 => format!("Plugin {label} can't run: 1 {kind} provider waits for it"),
                    n => format!("Plugin {label} can't run: {n} {kind} providers wait for it"),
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

/// Whether nothing checks `provider`, or `feed` of it, any more: one is switched off or gone, or the plugin is off.
/// A check that was under way then still ends, but an alert that it raised would stay, as what ends those about
/// checks ([`try_update`], the reload after an edit) has run or runs without it.
pub fn is_unchecked(
    tx: &Connection,
    modules: &crate::modules::Catalogues,
    provider: &str,
    feed: Option<&str>,
) -> rusqlite::Result<bool> {
    let module: Option<String> = tx
        .query_row(
            "SELECT module FROM feed_providers WHERE id = ?1 AND enabled
               AND (?2 IS NULL OR EXISTS (SELECT 1 FROM feeds WHERE id = ?2 AND enabled))",
            params![provider, feed],
            |r| r.get(0),
        )
        .optional()?;
    let Some(module) = module else { return Ok(true) };
    Ok(modules.downloads.waiting(&module).is_some()
        && crate::modules::plugins::are_off(tx)?.contains_key(&module))
}

/// The unsettled alerts about failing checks and quiet feeds, by key, and their providers.
fn failing(c: &Connection) -> rusqlite::Result<Vec<(String, String, String)>> {
    c.prepare(
        "SELECT a.dedupe_key, iif(a.kind LIKE 'lookup%', 'lookup', 'download'),
            COALESCE(f.provider_id, replace(substr(a.dedupe_key, length(a.kind) + 2), ':backup', '')) FROM alerts a
         LEFT JOIN feeds f ON a.kind IN ('feed_down', 'feed_stale') AND a.dedupe_key = a.kind || ':' || f.id
         WHERE (a.state = 'open' OR a.resolved_by_hand = 1) AND a.kind IN ('feed_provider_down', 'feed_files_failing',
            'feed_provider_listing_incomplete', 'feed_provider_other_account', 'feed_provider_on_backup', 'feed_down', 'feed_stale',
            'lookup_provider_down',
            'lookup_provider_auth_failed', 'lookup_self_test_failed')",
    )?
    .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
    .collect()
}

fn unsettled(c: &Connection) -> rusqlite::Result<BTreeSet<String>> {
    c.prepare("SELECT dedupe_key FROM alerts WHERE kind = ?1 AND (state = 'open' OR resolved_by_hand = 1)")?
        .query_map([KIND], |r| r.get(0))?
        .collect()
}
