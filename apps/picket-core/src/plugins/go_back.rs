//! Back from a plugin to the built-in module of the same name ([`crate::modules::built_in`]).

use rusqlite::{OptionalExtension, Transaction};

use super::switch::{Changed, Moved, Named, Said, named_host, untold};
use crate::alerts::Changes;
use crate::config::Actor;
use crate::error::{CoreError, CoreResult};
use crate::modules::built_in::{TakeOver, decided};
use crate::state::SharedState;

/// What going back to the built-in module does.
#[derive(Clone, Debug, serde::Serialize, schemars::JsonSchema)]
pub struct GoBack {
    /// Core's release, which is the built-in module's version.
    pub version: String,
    /// The providers that use the module.
    pub providers: Vec<Named>,
    pub changed: Vec<Changed>,
    /// Those that read from another host then. What `secrets` names can go there.
    pub moved: Vec<Moved>,
    /// Those whose settings the built-in module refuses: as long as there is one, there is no way back.
    pub refused: Vec<Said>,
}

fn no_plugin(module: &str) -> CoreError {
    CoreError::NotFound(format!("no plugin {module:?} in the place of a built-in module"))
}

/// The version of the plugin and its build. It is there while the built-in module stands in for it, too.
fn row(c: &rusqlite::Connection, module: &str) -> CoreResult<Option<(String, String)>> {
    let sql = "SELECT version, identity FROM plugins WHERE module = ?1";
    Ok(c.query_row(sql, [module], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?)
}

/// What [`go_back`] would do.
pub async fn look(state: &SharedState, module: &str) -> CoreResult<GoBack> {
    let modules = state.config.modules.as_of_now();
    let (id, now) = (module.to_owned(), state.clock.now());
    let read = move |c: &rusqlite::Connection| {
        row(c, &id)?
            .filter(|_| modules.downloads.has_built_in(&id))
            .ok_or_else(|| no_plugin(&id))?;
        let before = crate::config::store::load_selected(c, None, &modules).map_err(CoreError::Other)?;
        TakeOver::of(c, before, &id, now).map_err(CoreError::Other)
    };
    let over = state.db.read(move |c| read(c)).await?;
    let of_module = over.before.feed_providers.values().filter(|p| p.module == module);
    Ok(GoBack {
        version: picket_api::release_version().to_owned(),
        providers: of_module.map(Named::of).collect(),
        changed: over.changed,
        moved: over.moved,
        refused: over.refused,
    })
}

/// Has the built-in module take over. The plugin goes; its providers keep their settings and feeds, and
/// their next check is a full one. `told`: the providers of which somebody knows that their secrets go to
/// another host.
pub async fn go_back(state: &SharedState, module: &str, told: &[String], actor: &Actor) -> CoreResult<()> {
    let now = state.clock.now();
    let modules = state.config.modules.as_of_now();
    let registry = state.config.modules.downloads.clone();
    let (id, actor, alerts) = (module.to_owned(), actor.clone(), state.alerts.clone());
    let (gone, noted, told) = (id.clone(), alerts.clone(), told.to_vec());
    let change = move |tx: &Transaction<'_>| {
        let (version, identity) = row(tx, &id)?.ok_or_else(|| no_plugin(&id))?;
        let before = crate::config::store::load_selected(tx, None, &modules).map_err(CoreError::Other)?;
        let over = TakeOver::of(tx, before, &id, now).map_err(CoreError::Other)?;
        if let Some(Said { provider, reason }) = over.refused.first() {
            return Err(CoreError::ConflictCode(
                "built_in_refuses",
                format!(
                    "Picket's own version refuses the settings of {:?}: {reason}",
                    provider.name
                ),
            ));
        }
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
        over.store(tx, &id, &version, &actor, now)
            .map_err(CoreError::Other)?;
        crate::config::change::bump_revision(tx)?;
        let mut changes = Changes::default();
        decided(tx, &alerts, &id, &mut changes).map_err(CoreError::Other)?;
        Ok((changes, identity))
    };
    let after = move |(changes, _): &(Changes, String)| {
        registry.remove_plugin(&gone);
        noted.committed(changes);
        Ok(())
    };
    let (changes, identity) = state.config.change_settings(change, after).await?;
    state.plugins.programs.retire(&identity);
    state.alerts.announce(changes);
    state.feeds.reload(state).await;
    Ok(())
}
