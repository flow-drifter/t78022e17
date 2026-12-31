//! What core keeps of plugins, the download modules that are programs of their own
//! ([`picket_download::plugin`], docs/decisions/0380-modules-that-can-be-missing.md).
//!
//! A row of `plugins` makes a module name a plugin's, whether or not the program is there. Each
//! provider's row has what the plugin said of the provider's configuration, and which build said it. So
//! core starts, checks a backup and saves other objects without the program.

use anyhow::Result;
use picket_download::{ConfigDescription, DownloadModule, FeedFormat, ModuleDescription, Plugin, plugin};
use rusqlite::{Connection, OptionalExtension, Transaction};
use serde_json::{Value, json};

use super::Catalogues;
use crate::config::model::{FeedProviderDef, Model};
use crate::config::validate::{Issue, Severity};
use crate::error::{CoreError, CoreResult};

/// `modules` and a stand-in for each plugin that `conn` knows. None runs: each waits for its program,
/// and so do its providers. What can't be read there makes only that plugin wait.
pub fn with_stored(conn: &Connection, modules: &Catalogues) -> Result<Catalogues> {
    let out = modules.as_of_now();
    let mut st = conn.prepare("SELECT module, identity, description_json FROM plugins")?;
    let rows: Vec<(String, String, Vec<u8>)> = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, bytes(r, 2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    for (module, identity, description) in rows {
        let described = serde_json::from_slice::<ModuleDescription>(&description)
            .map_err(|e| e.to_string())
            .and_then(|d| plugin::check_module(&d).map(|()| d))
            .ok()
            .filter(|d| d.id == module);
        let formats = described.as_ref().map_or(&[][..], |d| &d.formats);
        let (answers, whole) = answers(conn, &module, &identity, formats)?;
        let why = if described.is_some() && whole {
            format!("the plugin {module:?} isn't there")
        } else {
            tracing::warn!(module, "what core stored of a plugin is damaged");
            format!("what core stored of the plugin {module:?} is damaged")
        };
        let described = described.unwrap_or_else(|| undescribed(&module));
        let stand_in = Plugin::new(identity, described, answers, Err(why));
        if let Err(error) = out.downloads.set_plugin(std::sync::Arc::new(stand_in)) {
            tracing::warn!(module, error, "a stored plugin is left out");
        }
    }
    Ok(out)
}

/// A column's text as it is: SQLite keeps text that isn't UTF-8 too.
fn bytes(r: &rusqlite::Row<'_>, column: usize) -> rusqlite::Result<Vec<u8>> {
    use rusqlite::types::ValueRef::{Blob, Text};
    Ok(match r.get_ref(column)? {
        Text(b) | Blob(b) => b.to_vec(),
        _ => Vec::new(),
    })
}

/// A module that nothing is known of. It may list files, so that a pattern isn't taken for a name.
fn undescribed(module: &str) -> ModuleDescription {
    ModuleDescription {
        id: module.to_owned(),
        config_schema: json!({"type": "object"}),
        // Their bodies are kept for it.
        receives_sqs_messages: true,
        lists_files: true,
        fixed_file: None,
        default_files: vec![],
        formats: FeedFormat::ALL.to_vec(),
        default_feed: json!({}),
        max_concurrent: 1,
        keeps_slot_while_downloading: false,
    }
}

/// What the build `identity` said of the module's providers, and whether it is there for each of them.
fn answers(
    conn: &Connection,
    module: &str,
    identity: &str,
    formats: &[FeedFormat],
) -> Result<(Vec<ConfigDescription>, bool)> {
    let mut st = conn.prepare(
        "SELECT config_json, plugin_answer_json, plugin_identity IS ?2 FROM feed_providers WHERE module = ?1",
    )?;
    let rows = st.query_map([module, identity], |r| {
        Ok((r.get::<_, String>(0)?, bytes(r, 1)?, r.get::<_, bool>(2)?))
    })?;
    let (mut out, mut whole) = (Vec::new(), true);
    for row in rows {
        let (config, answer, by_this) = row?;
        let answer = by_this
            .then_some(answer)
            .and_then(|a| serde_json::from_slice::<ConfigDescription>(&a).ok())
            .filter(|a| plugin::check_config(a, formats).is_ok())
            .filter(|a| serde_json::from_str::<Value>(&config).is_ok_and(|c| c == a.config));
        match answer {
            Some(a) => out.push(a),
            None => whole = false,
        }
    }
    Ok((out, whole))
}

/// What a provider's row holds of its plugin: `plugin_identity` and `plugin_answer_json`, both `None`
/// for a built-in module.
pub fn row_of(modules: &Catalogues, p: &FeedProviderDef) -> Result<(Option<String>, Option<String>)> {
    let Some(plugin) = modules.downloads.plugin(&p.module) else {
        return Ok((None, None));
    };
    let Some(answer) = plugin.described(&p.config) else {
        // A row without one would make the whole plugin wait after the next start.
        anyhow::ensure!(
            plugin.waiting().is_some(),
            "the plugin {:?} hasn't checked the settings of {:?}",
            p.module,
            p.id
        );
        return Ok((None, None));
    };
    let answer = ConfigDescription {
        // It was for the save that converted the configuration.
        notice: None,
        ..answer.as_ref().clone()
    };
    Ok((
        Some(plugin.identity().to_owned()),
        Some(serde_json::to_string(&answer)?),
    ))
}

/// Why a plugin's provider `id` can't be saved as `after` has it: the plugin that answered isn't the one
/// `tx` knows, or it hasn't accepted the configuration. A configuration that stays as it was
/// needs no answer.
pub fn check_save(tx: &Transaction<'_>, before: &Model, after: &Model, id: &str) -> CoreResult<()> {
    let Some(p) = after.feed_providers.get(id) else {
        return Ok(());
    };
    let Some(plugin) = after.modules.downloads.plugin(&p.module) else {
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
    let old = before.feed_providers.get(id);
    if old.is_some_and(|o| o.module == p.module && o.config == p.config) {
        return Ok(());
    }
    let refused = match plugin.waiting() {
        Some(why) => Some(format!("{why}: its settings can't be changed until it is back")),
        None => plugin.normalize_config(&p.config).err(),
    };
    refused.map_or(Ok(()), |message| {
        Err(CoreError::Validation(vec![Issue {
            severity: Severity::Error,
            entity: "feed_provider".into(),
            id: id.to_owned(),
            field: Some("config".into()),
            code: "bad_config".into(),
            message,
        }]))
    })
}
