//! Switching a plugin off and on again without removing it
//! (docs/decisions/0430-plugins-in-the-place-of-built-in-modules.md).
//!
//! `plugins.off` is the choice, and the row and the file stay. While a plugin is off, the built-in module of
//! its name stands in for it, as for one whose file can't be read. If there is none, or if it refuses the
//! settings of a provider, the providers wait.

use std::sync::Arc;

use picket_download::process::Described;
use rusqlite::{OptionalExtension, Transaction, params};
use serde_json::json;

use super::switch::{By, Changed, Moved, Named, Said, Told, Upload, journal, named_host, untold};
use super::{lookup, switch};
use crate::alerts::Changes;
use crate::config::Actor;
use crate::config::model::Model;
use crate::error::{CoreError, CoreResult};
use crate::modules::built_in::{TakeOver, decided, neither};
use crate::modules::plugins::{Kind, Row, damaged, switched_off};
use crate::modules::programs::Installed;
use crate::state::SharedState;

/// What switching a plugin on would do.
#[derive(Clone, Debug, serde::Serialize, schemars::JsonSchema)]
pub struct SwitchOn {
    /// Which build was asked: switching on takes it, so that no other one runs.
    pub build: String,
    /// The plugin's version.
    pub version: String,
    /// The providers that use the module.
    pub providers: Vec<Named>,
    /// Those that get other settings, as its defaults differ.
    pub changed: Vec<Changed>,
    /// Those that read from another host then. What `secrets` names can go there.
    pub moved: Vec<Moved>,
    /// Those that keep their settings, although its defaults differ, and why.
    pub kept: Vec<Said>,
    /// Those whose settings it refuses: as long as there is one, it stays off.
    pub refused: Vec<Said>,
}

async fn row(state: &SharedState, module: &str) -> CoreResult<Row> {
    let row = super::row_of(state, module).await?.filter(|r| !r.removed);
    row.ok_or_else(|| CoreError::NotFound(format!("no plugin {module:?}")))
}

/// A plugin that is switched off, and its file.
enum Ready {
    Download(Upload, Arc<Installed>),
    Lookup(lookup::Upload, Arc<Installed>),
}

async fn ready(state: &SharedState, module: &str, told: &Told) -> CoreResult<Ready> {
    let row = row(state, module).await?;
    if !row.off {
        return Err(CoreError::Conflict(format!(
            "the plugin {module:?} is switched on already"
        )));
    }
    let (programs, id) = (state.plugins.programs.clone(), module.to_owned());
    let (identity, protocol) = (row.identity.clone(), row.protocol);
    let program = tokio::task::spawn_blocking(move || programs.find(&id, &identity, protocol))
        .await
        .map_err(anyhow::Error::from)?
        .map_err(|fault| super::unusable(fault.why))?;
    let (identity, version, file_name, size) = (row.identity, row.version, row.file_name, row.size);
    let ready = match row.kind {
        Kind::Download => row.description.map(|module| {
            let told = told.clone();
            let described = Described { module, version };
            Ready::Download(
                Upload {
                    identity,
                    described,
                    file_name,
                    size,
                    told,
                },
                program,
            )
        }),
        Kind::Lookup => row.lookup.map(|module| {
            Ready::Lookup(
                lookup::Upload {
                    identity,
                    module,
                    version,
                    file_name,
                    size,
                },
                program,
            )
        }),
    };
    ready.ok_or_else(|| super::unusable(damaged(module)))
}

/// Asks the plugin what [`on`] would do.
pub async fn look(state: &SharedState, module: &str) -> CoreResult<SwitchOn> {
    Ok(match ready(state, module, &Told::new()).await? {
        Ready::Download(u, program) => {
            let mut plan = switch::plan(state, &u.identity, &u.described, program).await?;
            // It doesn't go on before the plugin has answered.
            plan.refused.append(&mut plan.unanswered);
            SwitchOn {
                build: u.identity,
                version: u.described.version,
                providers: plan.providers,
                changed: plan.changed,
                moved: plan.moved,
                kept: plan.kept,
                refused: plan.refused,
            }
        }
        Ready::Lookup(u, program) => {
            let plan = lookup::plan(state, &u.identity, &u.module, program).await?;
            SwitchOn {
                build: u.identity,
                version: u.version,
                providers: plan.providers,
                changed: plan.changed,
                moved: vec![],
                kept: plan.kept,
                refused: plan.refused,
            }
        }
    })
}

/// Switches the plugin `module` on: as if somebody uploaded its file again. If it refuses the settings of a
/// provider, it stays off. `build` is the one that the person was told of, and `told` says whose secrets go to
/// which other host then.
pub async fn on(
    state: &SharedState,
    module: &str,
    build: &str,
    told: &Told,
    actor: &Actor,
) -> CoreResult<()> {
    let _one = state.plugins.changing.lock().await;
    let by = By::On(actor.clone());
    let ready = ready(state, module, told).await?;
    let (Ready::Download(Upload { identity, .. }, _) | Ready::Lookup(lookup::Upload { identity, .. }, _)) =
        &ready;
    if identity != build {
        return Err(CoreError::ConflictCode(
            "plugin_changed",
            format!("another version of {module:?} was uploaded since: look at it again"),
        ));
    }
    match ready {
        Ready::Download(u, program) => switch::install(state, &u, program, &by).await.map(|_| ())?,
        Ready::Lookup(u, program) => lookup::install(state, &u, program, &by).await?,
    }
    tracing::info!(module, "a plugin was switched on");
    Ok(())
}

/// The row of a plugin that somebody switched on. It counts as uploaded on this release.
pub(super) fn write_on(
    tx: &Transaction<'_>,
    now: jiff::Timestamp,
    actor: &Actor,
    module: &str,
    version: &str,
) -> CoreResult<()> {
    let release = picket_api::release_version();
    tx.execute(
        "UPDATE plugins SET off = 0, core_release = ?2 WHERE module = ?1",
        params![module, release],
    )?;
    journal(
        tx,
        now,
        actor,
        "plugin",
        module,
        json!({"op": "on", "version": version}),
    )?;
    Ok(())
}

/// Why the providers of `module` wait while its plugin is off: also why the built-in module doesn't run instead.
fn waits_because(module: &str, over: Option<&TakeOver>) -> String {
    let off = switched_off(module);
    let refuses = over
        .filter(|o| !o.refused.is_empty())
        .and_then(TakeOver::objection);
    refuses.map_or_else(|| off.clone(), |no| neither(&off, &no))
}

/// [`waits_because`], for the providers as `model` has them.
pub(super) fn reason(
    tx: &Transaction<'_>,
    model: Model,
    module: &str,
    now: jiff::Timestamp,
) -> CoreResult<String> {
    if !model.modules.downloads.has_built_in(module) {
        return Ok(switched_off(module));
    }
    let over = TakeOver::of(tx, model, module, now).map_err(CoreError::Other)?;
    Ok(waits_because(module, Some(&over)))
}

/// Switches the plugin `module` off. If the module is built in too and takes the providers' settings, that one
/// runs, and `told` says of which moves of secrets the person knows. Else the providers wait: `expected`
/// are those that the person was told of, and any other one stops it. While they wait, it can be repeated: the
/// built-in module runs once it takes their settings.
pub async fn off(
    state: &SharedState,
    module: &str,
    expected: &[String],
    told: &Told,
    actor: &Actor,
) -> CoreResult<()> {
    let _one = state.plugins.changing.lock().await;
    let kind = row(state, module).await?.kind;
    let now = state.clock.now();
    let old = state.config.modules.as_of_now();
    let modules = state.config.modules.clone();
    let (id, actor, alerts) = (module.to_owned(), actor.clone(), state.alerts.clone());
    let (switched, noted) = (id.clone(), alerts.clone());
    let (expected, told) = (expected.to_vec(), told.clone());
    let change = move |tx: &Transaction<'_>| {
        let had: Option<(String, bool)> = tx
            .query_row(
                "SELECT version, off FROM plugins WHERE module = ?1 AND NOT removed",
                [&id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (version, was_off) = had.ok_or_else(|| CoreError::NotFound(format!("no plugin {id:?}")))?;
        let already = || CoreError::Conflict(format!("the plugin {id:?} is switched off already"));
        if was_off && old.downloads.plugin(&id).is_none() {
            return Err(already());
        }
        let before = crate::config::store::load_selected(tx, None, &old).map_err(CoreError::Other)?;
        let over = if kind == Kind::Download && old.downloads.has_built_in(&id) {
            Some(TakeOver::of(tx, before.clone(), &id, now).map_err(CoreError::Other)?)
        } else {
            None
        };
        let why = waits_because(&id, over.as_ref());
        let over = over.filter(|o| o.refused.is_empty());
        if was_off && over.is_none() {
            return Err(already());
        }
        let mut changes = Changes::default();
        if let Some(over) = &over {
            if let Some(m) = untold(&over.moved, &told) {
                return Err(CoreError::ConflictCode(
                    "configuration_changed",
                    format!(
                        "{:?} would send its secrets to {} now: look at it again",
                        m.provider.name,
                        named_host(&m.to)
                    ),
                ));
            }
            over.stand_in(tx, &id, &actor, now).map_err(CoreError::Other)?;
        } else {
            let feeds = before
                .feed_providers
                .values()
                .filter(|p| p.module == id)
                .map(Named::of);
            let lookups = before
                .lookup_providers
                .values()
                .filter(|p| p.module == id)
                .map(lookup::named);
            match kind {
                Kind::Download => super::switch::all_told(feeds, &expected)?,
                Kind::Lookup => super::switch::all_told(lookups, &expected)?,
            }
        }
        tx.execute("UPDATE plugins SET off = 1 WHERE module = ?1", [&id])?;
        let release = over.is_some().then(picket_api::release_version);
        let diff = json!({"op": "off", "version": version, "built_in": release});
        journal(tx, now, &actor, "plugin", &id, diff)?;
        crate::config::change::bump_revision(tx)?;
        decided(tx, &alerts, &id, &mut changes).map_err(CoreError::Other)?;
        Ok((changes, over.is_none().then_some(why)))
    };
    let after = move |(changes, waits): &(Changes, Option<String>)| {
        noted.committed(changes);
        let Some(why) = waits else {
            modules.downloads.remove_plugin(&switched);
            return Ok(());
        };
        // Checks and lookups under way end with the program they began with.
        if let Some(plugin) = modules.downloads.plugin(&switched) {
            let waits = Arc::new(plugin.without_program(why.clone()));
            modules.downloads.set_plugin(waits).map_err(CoreError::Invalid)?;
        }
        if let Some(plugin) = modules.lookups.plugin(&switched) {
            let waits = Arc::new(plugin.without_program(why.clone()));
            modules.lookups.set_plugin(waits).map_err(CoreError::Invalid)?;
        }
        Ok(())
    };
    let (changes, _) = state.config.change_settings(change, after).await?;
    state.alerts.announce(changes);
    match kind {
        Kind::Download => drop(state.feeds.reload(state).await),
        Kind::Lookup => lookup::followed(state).await,
    }
    tracing::info!(module, "a plugin was switched off");
    Ok(())
}
