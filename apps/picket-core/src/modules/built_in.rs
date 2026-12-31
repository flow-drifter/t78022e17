//! A built-in download module and a plugin with its name: which of the two runs
//! (docs/decisions/0430-plugins-in-the-place-of-built-in-modules.md).
//!
//! A plugin's row in `plugins` says that it has the module. So a take-over by the built-in module removes
//! the row, whether somebody asked for it ([`crate::plugins::go_back`]) or a start of Core decided it
//! ([`at_start`]).

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use anyhow::Result;
use picket_download::{ConfigDescription, Plugin};
use rusqlite::{Connection, OptionalExtension, Transaction};
use serde_json::json;

use super::Catalogues;
use super::plugins::Row;
use crate::alerts::{Alerts, Changes, RaiseSpec, Severity};
use crate::config::model::{EntityKind, Model};
use crate::config::{Actor, change, feed_live, store};
use crate::plugins::switch::{
    Changed, Moved, Named, Said, Told, broken, journal, moved, named_host, settings, untold,
};

const KIND: &str = "built_in_module";

/// Whether the plugin goes before the built-in module: Core has the release that it was uploaded on, or it
/// has a higher version than Core.
pub fn goes_first(row: &Row) -> bool {
    let core = picket_api::release_version();
    !row.removed
        && (row.core_release == core
            || picket_version::compare_versions(&row.version, core) == Some(Ordering::Greater))
}

/// The built-in module in the place of the plugin: what that makes of the module's providers.
pub struct TakeOver {
    pub before: Model,
    pub after: Model,
    /// The providers that the plugin read last, and from which host. The others are the built-in module's
    /// already: it stood in for the plugin.
    from_plugin: BTreeMap<String, String>,
    pub changed: Vec<Changed>,
    pub moved: Vec<Moved>,
    /// Those whose settings it refuses: it can't take over.
    pub refused: Vec<Said>,
}

impl TakeOver {
    /// `before` is with the plugin.
    pub fn of(conn: &Connection, before: Model, module: &str, now: jiff::Timestamp) -> Result<Self> {
        let mut after = before.clone();
        after.modules = before.modules.as_of_now();
        after.modules.downloads.remove_plugin(module);
        // As the plugin said it when it was last asked, also if the settings changed while it couldn't run.
        let from_plugin: BTreeMap<String, String> = conn
            .prepare(
                "SELECT id, plugin_answer_json FROM feed_providers WHERE module = ?1 AND plugin_identity IS NOT NULL",
            )?
            .query_map([module], |r| {
                let said = serde_json::from_slice::<ConfigDescription>(&super::plugins::bytes(r, 1)?);
                Ok((r.get(0)?, said.map_or_else(|_| String::new(), |d| feed_live::host_of(d.location))))
            })?
            .collect::<rusqlite::Result<_>>()?;
        let mut kept = kept_secrets(conn, module)?;
        let (mut changed, mut moves, mut refused) = (vec![], vec![], vec![]);
        for p in before.feed_providers.values().filter(|p| p.module == module) {
            let provider = Named::of(p);
            let mut next = feed_live::refreshed_provider(&after.modules, p.clone());
            match after.modules.downloads.normalize(module, &next.config) {
                Err(reason) => {
                    refused.push(Said { provider, reason });
                    continue;
                }
                Ok(n) if n.config != next.config => feed_live::with_normalized_config(&mut next, n.config),
                Ok(_) => {}
            }
            if let Some(from) = from_plugin.get(&p.id) {
                let to = feed_live::destination(&after.modules, &next);
                let kept = kept.remove(&p.id).unwrap_or_default();
                moves.extend(moved(&provider, from, to, &next.config, kept));
            }
            let settings = settings(&p.config, &next.config);
            if !settings.is_empty() {
                changed.push(Changed { provider, settings });
            }
            after.feed_providers.insert(p.id.clone(), next);
        }
        if refused.is_empty() {
            refused = broken(&before, &after, module, now);
        }
        Ok(Self {
            before,
            after,
            from_plugin,
            changed,
            moved: moves,
            refused,
        })
    }

    /// Why the built-in module can't take over without somebody who agrees to it.
    pub fn objection(&self) -> Option<String> {
        if let Some(Said { provider, reason }) = self.refused.first() {
            return Some(format!(
                "it refuses the settings of {:?}: {reason}",
                provider.name
            ));
        }
        let m = untold(&self.moved, &Told::new())?;
        Some(format!(
            "{:?} would send its secrets to {} instead of {}",
            m.provider.name,
            named_host(&m.to),
            named_host(&m.from)
        ))
    }

    /// Gives the providers to the built-in module. What the plugin remembered goes, so that the next checks
    /// are full ones, and so does what it said of them.
    fn give(&self, tx: &Transaction<'_>, module: &str, now: jiff::Timestamp) -> Result<()> {
        for p in self.after.feed_providers.values().filter(|p| p.module == module) {
            change::persist_feed_provider(tx, now, &self.before, &self.after, &p.id)?;
            if self.from_plugin.contains_key(&p.id) {
                change::check_in_full(tx, &self.after, &p.id)?;
            }
        }
        tx.execute(
            "UPDATE feed_providers SET plugin_identity = NULL, plugin_answer_json = NULL WHERE module = ?1",
            [module],
        )?;
        Ok(())
    }

    /// Stores it, for good, and in the journal: the plugin's row goes, which has `version`.
    pub fn store(
        &self,
        tx: &Transaction<'_>,
        module: &str,
        version: &str,
        actor: &Actor,
        now: jiff::Timestamp,
    ) -> Result<()> {
        tx.execute("DELETE FROM plugins WHERE module = ?1", [module])?;
        let release = picket_api::release_version();
        let diff = json!({"op": "delete", "version": version, "built_in": release});
        journal(tx, now, actor, "plugin", module, diff)?;
        self.stand_in(tx, module, actor, now)
    }

    /// Gives the providers to the built-in module, and journals what that changes of them. The plugin's row stays.
    pub fn stand_in(
        &self,
        tx: &Transaction<'_>,
        module: &str,
        actor: &Actor,
        now: jiff::Timestamp,
    ) -> Result<()> {
        self.give(tx, module, now)?;
        for c in &self.changed {
            let kind = EntityKind::FeedProvider;
            change::journal_diff(tx, now, actor, &self.before, &self.after, kind, &c.provider.id)?;
        }
        Ok(())
    }
}

/// The names of the secrets that a plugin's module keeps for its providers, by provider.
pub fn kept_secrets(conn: &Connection, module: &str) -> Result<HashMap<String, Vec<String>>> {
    let mut st = conn.prepare(
        "SELECT p.id, s.name FROM provider_secrets s JOIN feed_providers p ON p.id = s.provider_id
         WHERE p.module = ?1 ORDER BY s.name",
    )?;
    let mut names = HashMap::<_, Vec<_>>::new();
    for row in st.query_map([module], |r| Ok((r.get(0)?, r.get(1)?)))? {
        let (provider, name) = row?;
        names.entry(provider).or_default().push(name);
    }
    Ok(names)
}

/// Whether a plugin that can't run now may be able to without another upload.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Later {
    Never,
    /// Once its file can be read.
    Read,
    /// Once it has been asked about its providers: it lacks no more than that.
    Ask,
    /// Once somebody switches it on again. This goes before the versions.
    SwitchedOn,
}

/// What a start decided and has to be stored, and told.
pub enum Decision {
    /// The built-in module takes over, for good.
    BuiltIn(Row, String, Box<TakeOver>),
    /// It stands in for a plugin that keeps its place ([`crate::plugins::switch::after_start`]).
    Meanwhile(Row, Later, String, Box<TakeOver>),
    /// The plugin stays, although this release goes before it.
    Stays(Row, String),
    /// What an earlier start said of this module is over.
    Over(String),
}

/// Which of the two runs from this start on: `Some` plugin, or `None` for the built-in module. Nothing is
/// stored here.
pub fn at_start(
    conn: &Connection,
    modules: &Catalogues,
    row: Row,
    plugin: Plugin,
    later: Later,
    now: jiff::Timestamp,
) -> Result<(Option<Plugin>, Option<Decision>)> {
    let module = row.module.clone();
    let first = goes_first(&row);
    let fault = plugin.waiting().map(str::to_owned);
    if first && fault.is_none() {
        return Ok((Some(plugin), Some(Decision::Over(module))));
    }
    let with = modules.as_of_now();
    let stand_in = plugin.without_program(String::new());
    if let Err(e) = with.downloads.set_plugin(Arc::new(stand_in)) {
        anyhow::bail!("the plugin {module:?}: {e}");
    }
    let before = store::load_selected(conn, Some(EntityKind::Feed), &with)?;
    let over = TakeOver::of(conn, before, &module, now)?;
    let why = fault.clone().unwrap_or_else(|| superseded(&row));
    Ok(match (over.objection(), fault) {
        (None, _) if later == Later::SwitchedOn || first && later != Later::Never => {
            (None, Some(Decision::Meanwhile(row, later, why, Box::new(over))))
        }
        (None, _) => (None, Some(Decision::BuiltIn(row, why, Box::new(over)))),
        (Some(no), None) => (Some(plugin), Some(Decision::Stays(row, no))),
        (Some(no), Some(fault)) => {
            let why = neither(&fault, &no);
            (Some(plugin.without_program(why)), Some(Decision::Over(module)))
        }
    })
}

/// Why neither of the two runs: `fault` of the plugin, and `no` of the built-in module.
pub fn neither(fault: &str, no: &str) -> String {
    format!("{fault}. Picket's own version can't take its place: {no}")
}

/// Why the built-in module goes before the plugin.
fn superseded(row: &Row) -> String {
    let (core, module) = (picket_api::release_version(), &row.module);
    if picket_version::compare_versions(&row.version, core) == Some(Ordering::Less) {
        return format!(
            "Picket {core} is newer than the plugin {module:?} {}",
            row.version
        );
    }
    format!(
        "the plugin {module:?} {} was uploaded on Picket {}, and Picket {core} has this module itself",
        row.version, row.core_release
    )
}

/// Stores what the start decided, in its transaction, and raises the notices.
pub fn settle(
    tx: &Transaction<'_>,
    decisions: &[Decision],
    alerts: &Alerts,
    now: jiff::Timestamp,
) -> Result<Changes> {
    let mut changes = Changes::default();
    for d in decisions {
        let (row, runs, reason) = match d {
            Decision::BuiltIn(row, why, over) => {
                over.store(tx, &row.module, &row.version, &Actor::system(), now)?;
                (row, "built_in", why)
            }
            Decision::Meanwhile(row, later, why, over) => {
                over.give(tx, &row.module, now)?;
                if matches!(later, Later::Ask | Later::SwitchedOn) {
                    // It is asked in a moment, or somebody chose this.
                    continue;
                }
                (row, "meanwhile", why)
            }
            Decision::Stays(row, why) => (row, "plugin", why),
            Decision::Over(module) => {
                let by = json!({"by": "it isn't so any more"});
                alerts.resolve_in(tx, &key(module), Some(&by), &mut changes)?;
                continue;
            }
        };
        tell(tx, alerts, row, runs, reason, &mut changes)?;
    }
    Ok(changes)
}

/// Raises the notice, unless somebody has read it and the same module still runs.
pub fn tell(
    tx: &Transaction<'_>,
    alerts: &Alerts,
    row: &Row,
    runs: &str,
    reason: &str,
    changes: &mut Changes,
) -> Result<()> {
    let spec = notice(row, runs, reason);
    let said: Option<String> = tx
        .query_row(
            "SELECT json_extract(details_json, '$.runs') FROM alerts
             WHERE dedupe_key = ?1 AND state <> 'open' AND resolved_by_hand = 1 ORDER BY id DESC LIMIT 1",
            [&spec.dedupe_key],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    if said.as_deref() != Some(runs) || runs == "built_in" {
        alerts.raise_or_refresh_in(tx, &spec, changes)?;
    }
    Ok(())
}

fn notice(row: &Row, runs: &str, reason: &str) -> RaiseSpec {
    let Row { module, version, .. } = row;
    let name = row.name().unwrap_or(module);
    let title = match runs {
        "plugin" => format!("Plugin {name} {version} stays in the place of Picket's own version"),
        _ => format!("Picket's own version of {module} runs instead of the plugin"),
    };
    RaiseSpec::new(
        KIND,
        Severity::Warning,
        key(module),
        title,
        json!({"module": module, "version": version, "file": row.file_name, "runs": runs, "reason": reason}),
    )
}

fn key(module: &str) -> String {
    format!("{KIND}:{module}")
}

/// Somebody has decided which one runs: what a start said of it is over.
pub fn decided(tx: &Transaction<'_>, alerts: &Alerts, module: &str, changes: &mut Changes) -> Result<()> {
    let by = json!({"by": "somebody chose the module that runs"});
    alerts.resolve_in(tx, &key(module), Some(&by), changes)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_lower_version_is_called_older() {
        let core = picket_api::release_version();
        let why = |version: &str| {
            let row = Row {
                module: "http".into(),
                kind: crate::modules::plugins::Kind::Download,
                identity: String::new(),
                description: None,
                lookup: None,
                version: version.into(),
                protocol: 1,
                file_name: String::new(),
                size: 0,
                uploaded_at: String::new(),
                core_release: "0.0.1".into(),
                removed: false,
                off: false,
            };
            assert!(!goes_first(&row), "{version}");
            superseded(&row)
        };
        assert!(why("0.0.2").contains("is newer than the plugin \"http\" 0.0.2"));
        for version in [core, "nightly"] {
            assert!(why(version).contains("was uploaded on Picket 0.0.1"), "{version}");
        }
    }
}
