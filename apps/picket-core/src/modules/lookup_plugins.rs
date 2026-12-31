//! What core keeps of lookup plugins ([`picket_lookup::plugin`]): as [`super::plugins`] does for download
//! modules, with the answers in the rows of the lookup providers.
//!
//! A configuration is stored with references to its secrets, and the plugin is asked about it with placeholders
//! in their place. So an answer is known by that form.

use std::sync::Arc;

use anyhow::Result;
use picket_lookup::LookupModule as _;
use picket_lookup::plugin::{self, ConfigDescription, ModuleDescription, Plugin, Runner};
use picket_lookup::secrets::with_placeholders;
use rusqlite::{Connection, OptionalExtension, Transaction};
use serde_json::{Value, json};

use super::Catalogues;
use crate::config::model::Model;
use crate::config::validate::{Issue, Severity};
use crate::error::{CoreError, CoreResult};

/// `config` as the plugin is asked about it.
pub fn asked(config: &Value) -> Value {
    with_placeholders(config).unwrap_or_else(|_| config.clone())
}

/// What a row of `plugins` says of a lookup module; `None` when it is damaged.
pub fn description(module: &str, json: &[u8]) -> Option<ModuleDescription> {
    serde_json::from_slice::<ModuleDescription>(json)
        .ok()
        .filter(|d| plugin::check_module(d).is_ok() && d.id == module)
}

/// The stand-in for the stored plugin `module`, which `runner` runs or says why nothing does.
pub fn stand_in(
    conn: &Connection,
    module: &str,
    identity: &str,
    description: Option<ModuleDescription>,
    runner: Result<Arc<dyn Runner>, String>,
) -> Result<Plugin> {
    let (answers, whole) = answers(conn, module, identity)?;
    let runner = match runner {
        Ok(_) if description.is_none() || !whole => {
            tracing::warn!(module, "what core stored of a plugin is damaged");
            Err(super::plugins::damaged(module))
        }
        runner => runner,
    };
    let described = description.unwrap_or_else(|| ModuleDescription {
        id: module.to_owned(),
        name: None,
        config_schema: json!({"type": "object"}),
    });
    Ok(Plugin::new(identity.to_owned(), described, answers, runner))
}

type Answers = Vec<(Value, Arc<ConfigDescription>)>;

/// What the build `identity` said of the module's providers, and whether it is there for each of them.
fn answers(conn: &Connection, module: &str, identity: &str) -> Result<(Answers, bool)> {
    let mut st = conn.prepare(
        "SELECT config_json, plugin_answer_json, plugin_identity IS ?2 FROM lookup_providers WHERE module = ?1",
    )?;
    let rows = st.query_map([module, identity], |r| {
        Ok((
            super::plugins::bytes(r, 0)?,
            super::plugins::bytes(r, 1)?,
            r.get::<_, bool>(2)?,
        ))
    })?;
    let (mut out, mut whole) = (Vec::new(), true);
    for row in rows {
        let (config, answer, by_this) = row?;
        let config = serde_json::from_slice::<Value>(&config).ok();
        let answer = by_this
            .then(|| serde_json::from_slice::<ConfigDescription>(&answer).ok())
            .flatten()
            .filter(|a| plugin::check_config(a).is_ok());
        match config.zip(answer) {
            Some((config, answer)) => out.push((asked(&config), Arc::new(answer))),
            None => whole = false,
        }
    }
    Ok((out, whole))
}

/// Has each plugin keep its answers for the providers that `model` has now.
pub fn stored_now(registry: &picket_lookup::Registry, model: &Model) {
    for plugin in registry.ids().iter().filter_map(|id| registry.plugin(id)) {
        let of_module = model
            .lookup_providers
            .values()
            .filter(|p| p.module == plugin.id());
        let configs: Vec<Value> = of_module.map(|p| asked(&p.config)).collect();
        plugin.stored_now(&configs);
    }
}

/// What the row of a provider of `module` with `config` holds of its plugin: `plugin_identity` and
/// `plugin_answer_json`, both `None` for a built-in module.
pub fn row_of(
    modules: &Catalogues,
    module: &str,
    config: &Value,
) -> Result<(Option<String>, Option<String>)> {
    let Some(plugin) = modules.lookups.plugin(module) else {
        return Ok((None, None));
    };
    let Some(answer) = plugin.described(&asked(config)) else {
        // A row without one would make the whole plugin wait after the next start.
        anyhow::ensure!(
            plugin.waiting().is_some(),
            "the plugin {module:?} hasn't checked these settings"
        );
        return Ok((None, None));
    };
    Ok((
        Some(plugin.identity().to_owned()),
        Some(serde_json::to_string(answer.as_ref())?),
    ))
}

/// Refuses to save the provider `id` when the plugin that answered isn't the one that `tx` knows, or can't be
/// asked about settings that change. Whether it accepts them is a rule of the model
/// ([`crate::config::validate`]).
pub fn check_save(tx: &Transaction<'_>, before: &Model, after: &Model, id: &str) -> CoreResult<()> {
    let Some(p) = after.lookup_providers.get(id) else {
        return Ok(());
    };
    let Some(plugin) = after.modules.lookups.plugin(&p.module) else {
        return Ok(());
    };
    let current: Option<String> = tx
        .query_row(
            "SELECT identity FROM plugins WHERE module = ?1",
            [&p.module],
            |r| r.get(0),
        )
        .optional()?;
    if current.as_deref() != Some(plugin.identity()) {
        return Err(CoreError::ConflictCode(
            "plugin_changed",
            format!("the plugin {:?} was just replaced: save again", p.module),
        ));
    }
    let old = before.lookup_providers.get(id);
    let same = old.is_some_and(|o| o.module == p.module && o.config == p.config);
    let Some(why) = plugin.waiting().filter(|_| !same) else {
        return Ok(());
    };
    Err(CoreError::Validation(vec![Issue {
        severity: Severity::Error,
        entity: "lookup_provider".into(),
        id: id.to_owned(),
        field: Some("config".into()),
        code: "bad_config".into(),
        message: format!("{why}: its settings can't be changed until it is back"),
    }]))
}
