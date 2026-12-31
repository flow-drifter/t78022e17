//! What core keeps of plugins, the modules that are programs of their own. This is the part for download
//! modules ([`picket_download::plugin`]; the other is [`super::lookup_plugins`], docs/decisions/0380-modules-that-can-be-missing.md).
//!
//! A row of `plugins` makes a module name a plugin's, whether or not the program is there. Each
//! provider's row has what the plugin said of the provider's configuration, and which build said it. So
//! core starts, checks a backup and saves other objects without the program.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::Result;
use picket_download::{
    ConfigDescription, DownloadModule, FeedFormat, ModuleDescription, Plugin, Runner, plugin,
};
use rusqlite::{Connection, OptionalExtension, Transaction};
use serde_json::{Value, json};

use super::Catalogues;
use super::built_in::{self, Decision, Later};
use super::programs::{Fault, Installed, Programs};
use crate::config::feed_live;
use crate::config::model::{FeedProviderDef, Model};
use crate::config::validate::{Issue, Severity};
use crate::error::{CoreError, CoreResult};
use crate::state::SharedState;

/// Which providers a plugin is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// Feed providers.
    Download,
    /// Lookup providers.
    Lookup,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Download => "download",
            Self::Lookup => "lookup",
        }
    }
}

/// A plugin as `core.db` has it.
#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub module: String,
    pub kind: Kind,
    /// The BLAKE3 of the program's file.
    pub identity: String,
    /// Of a download module; `None` when it is damaged.
    pub description: Option<ModuleDescription>,
    /// The same of a lookup module.
    pub lookup: Option<picket_lookup::plugin::ModuleDescription>,
    pub version: String,
    pub protocol: u32,
    /// The name of the file that was uploaded.
    pub file_name: String,
    pub size: u64,
    pub uploaded_at: String,
    pub core_release: String,
    pub removed: bool,
    /// Somebody switched it off: its program doesn't run, whatever version it has.
    pub off: bool,
}

impl Row {
    /// The module's name for people, if it says one.
    pub fn name(&self) -> Option<&str> {
        let lookup = self.lookup.as_ref().and_then(|d| d.name.as_deref());
        self.description
            .as_ref()
            .and_then(|d| d.name.as_deref())
            .or(lookup)
    }
}

pub fn rows(conn: &Connection) -> Result<Vec<Row>> {
    let mut st = conn.prepare(
        "SELECT module, identity, description_json, version, protocol, file_name, size, uploaded_at,
            core_release, removed, kind, off FROM plugins ORDER BY module",
    )?;
    let rows = st.query_map([], |r| {
        let module: String = r.get(0)?;
        let description = serde_json::from_slice::<ModuleDescription>(&bytes(r, 2)?)
            .ok()
            .filter(|d| plugin::check_module(d).is_ok() && d.id == module);
        let kind = kind_of(r, 10)?;
        Ok(Row {
            lookup: super::lookup_plugins::description(&module, &bytes(r, 2)?)
                .filter(|_| kind == Kind::Lookup),
            kind,
            module,
            identity: r.get(1)?,
            description,
            version: r.get(3)?,
            protocol: r.get(4)?,
            file_name: r.get(5)?,
            size: crate::util::nonneg(r.get(6)?),
            uploaded_at: r.get(7)?,
            core_release: r.get(8)?,
            removed: r.get(9)?,
            off: r.get(11)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// `modules` and the plugins that `conn` knows. Those whose file `programs` has can run; nothing is
/// started here. The others wait, and so do their providers. What can't be read makes only that plugin
/// wait. An offline command has no `programs`: it runs none.
pub fn with_stored(
    conn: &Connection,
    modules: &Catalogues,
    programs: Option<&Programs>,
    now: jiff::Timestamp,
) -> Result<Catalogues> {
    Ok(stored(conn, modules, programs, now)?.0)
}

/// [`with_stored`], and what was decided about plugins with the name of a built-in module.
pub fn stored(
    conn: &Connection,
    modules: &Catalogues,
    programs: Option<&Programs>,
    now: jiff::Timestamp,
) -> Result<(Catalogues, Vec<Decision>)> {
    let out = modules.as_of_now();
    let mut decisions = Vec::new();
    for row in rows(conn)? {
        let (module, identity) = (&row.module, &row.identity);
        if row.kind == Kind::Lookup {
            let runner = find(&row, programs).map(|p| p as Arc<dyn picket_lookup::plugin::Runner>);
            let runner = runner.map_err(|fault| fault.why);
            let plugin = super::lookup_plugins::stand_in(conn, module, identity, row.lookup.clone(), runner)?;
            if let Err(error) = out.lookups.set_plugin(Arc::new(plugin)) {
                tracing::warn!(module, error, "a stored plugin is left out");
            }
            continue;
        }
        let formats = row.description.as_ref().map_or(&[][..], |d| &d.formats);
        let (answers, whole) = answers(conn, module, identity, formats)?;
        let program = find(&row, programs);
        let later = match &program {
            _ if row.off => Later::SwitchedOn,
            Err(fault) if fault.may_pass => Later::Read,
            Ok(_) if row.description.is_some() && !whole => Later::Ask,
            _ => Later::Never,
        };
        let runner = match program {
            Ok(_) if row.description.is_none() || !whole => {
                tracing::warn!(module, "what core stored of a plugin is damaged");
                Err(damaged(module))
            }
            program => program.map(|p| p as Arc<dyn Runner>).map_err(|fault| fault.why),
        };
        let described = row.description.clone().unwrap_or_else(|| undescribed(module));
        let mut plugin = Plugin::new(identity.clone(), described, answers, runner);
        if out.downloads.has_built_in(module) {
            let (runs, decision) = built_in::at_start(conn, &out, row, plugin, later, now)?;
            decisions.extend(decision);
            match runs {
                Some(runs) => plugin = runs,
                None => continue,
            }
        }
        let plugin = Arc::new(plugin);
        if let Err(error) = out.downloads.set_plugin(plugin.clone()) {
            tracing::warn!(module = plugin.id(), error, "a stored plugin is left out");
        }
    }
    Ok((out, decisions))
}

/// Why the providers of a plugin wait whose rows can't be read.
pub fn damaged(module: &str) -> String {
    format!("what core stored of the plugin {module:?} is damaged: upload it again")
}

fn find(row: &Row, programs: Option<&Programs>) -> Result<Arc<Installed>, Fault> {
    let module = &row.module;
    if row.removed {
        return Err(Fault::lasting(removed(module)));
    }
    if row.off {
        return Err(Fault::lasting(switched_off(module)));
    }
    let programs =
        programs.ok_or_else(|| Fault::lasting(format!("the plugin {module:?} doesn't run here")))?;
    match programs.find(module, &row.identity, row.protocol) {
        Ok(program) => Ok(program),
        Err(Fault { why, may_pass }) => Err(Fault {
            why: format!(
                "the plugin {module:?} can't run: {why} (version {}, {})",
                row.version, row.file_name
            ),
            may_pass,
        }),
    }
}

/// Why the providers of a removed plugin wait.
pub fn removed(module: &str) -> String {
    format!("the plugin {module:?} was removed")
}

/// Why the providers of a plugin wait that somebody switched off.
pub fn switched_off(module: &str) -> String {
    format!("the plugin {module:?} is switched off")
}

fn kind_of(r: &rusqlite::Row<'_>, column: usize) -> rusqlite::Result<Kind> {
    Ok(match r.get_ref(column)?.as_str()? {
        "lookup" => Kind::Lookup,
        _ => Kind::Download,
    })
}

/// The modules whose plugin somebody switched off.
pub fn are_off(conn: &Connection) -> rusqlite::Result<BTreeMap<String, Kind>> {
    let mut st = conn.prepare("SELECT module, kind FROM plugins WHERE off AND NOT removed")?;
    st.query_map([], |r| Ok((r.get(0)?, kind_of(r, 1)?)))?.collect()
}

pub async fn switched_off_now(state: &SharedState, kind: Kind) -> CoreResult<BTreeSet<String>> {
    let off = state.db.read(|c| Ok::<_, CoreError>(are_off(c)?)).await?;
    Ok(off
        .into_iter()
        .filter(|(_, k)| *k == kind)
        .map(|(m, _)| m)
        .collect())
}

/// A column's text as it is: SQLite keeps text that isn't UTF-8 too.
pub(super) fn bytes(r: &rusqlite::Row<'_>, column: usize) -> rusqlite::Result<Vec<u8>> {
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
        name: None,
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
        // So that it can take over: with settings that only the plugin has it can't.
        Some(why) if after.modules.downloads.has_built_in(&p.module) => {
            let own = after.modules.as_of_now();
            own.downloads.remove_plugin(&p.module);
            feed_live::resolve_provider_definition(&own, p)
                .and_then(|p| own.downloads.normalize(&p.module, &p.config))
                .err()
                .map(|e| format!("{why}. Picket's own version can't take these settings either: {e}"))
        }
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
