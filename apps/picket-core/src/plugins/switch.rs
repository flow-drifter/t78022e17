//! Changing the program behind a module: an upload, another build, a removal.
//!
//! 1. **Plan**, outside any transaction: the new build is asked about each provider's configuration as it
//!    is stored. One that it refuses ends the change. Where it has other defaults than the build before,
//!    it is asked about the configuration that the provider gets with them too; if it refuses that, the
//!    provider keeps the one it has.
//! 2. **Commit**, in one transaction: the plugin's row, its answers, and the configurations that change,
//!    as edits of their source. If the configuration changed since the plan, the plan is made again.
//! 3. The registry changes on the database's writer right after the commit, so that no save comes between
//!    the two. Checks under way end with the program they began with.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use picket_download::process::{Described, PROTOCOL};
use picket_download::{ConfigDescription, DownloadModule, Plugin, Runner};
use rusqlite::{OptionalExtension, Transaction, params};
use serde_json::{Value, json};

use crate::alerts::{Changes, RaiseSpec, Severity};
use crate::config::model::{FeedProviderDef, Model, secret_refs_in};
use crate::config::{Actor, EntityKind, Issue, feed_live, validate};
use crate::error::{CoreError, CoreResult};
use crate::modules::Catalogues;
use crate::modules::plugins::removed;
use crate::modules::programs::Installed;
use crate::state::SharedState;

/// How often a plan is made anew because the configuration changed meanwhile.
const PLANS: usize = 3;

/// A provider as an answer or an alert names it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, schemars::JsonSchema)]
pub struct Named {
    pub id: String,
    pub name: String,
}

impl Named {
    pub fn of(p: &FeedProviderDef) -> Self {
        Self {
            id: p.id.clone(),
            name: p.name.clone(),
        }
    }
}

/// Something the new build says of a provider.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, schemars::JsonSchema)]
pub struct Said {
    #[serde(flatten)]
    pub provider: Named,
    pub reason: String,
}

/// A provider that gets other settings.
#[derive(Clone, Debug, serde::Serialize, schemars::JsonSchema)]
pub struct Changed {
    #[serde(flatten)]
    pub provider: Named,
    pub settings: Vec<Setting>,
}

/// A setting that changes. A secret in it is a reference such as `${secret:name}`.
#[derive(Clone, Debug, serde::Serialize, schemars::JsonSchema)]
pub struct Setting {
    pub key: String,
    /// Null if it isn't set.
    pub old: Value,
    pub new: Value,
}

fn settings(old: &Value, new: &Value) -> Vec<Setting> {
    let keys: BTreeSet<&String> = [old, new]
        .into_iter()
        .filter_map(Value::as_object)
        .flat_map(|o| o.keys())
        .collect();
    keys.into_iter()
        .filter(|k| old.get(k) != new.get(k))
        .map(|k| Setting {
            key: k.clone(),
            old: old[k].clone(),
            new: new[k].clone(),
        })
        .collect()
}

/// A provider that reads from another host than before, as the two builds say.
#[derive(Clone, Debug, serde::Serialize, schemars::JsonSchema)]
pub struct Moved {
    #[serde(flatten)]
    pub provider: Named,
    /// Empty if the build before didn't say it, or its answer is lost.
    pub from: String,
    /// Empty if the new build doesn't say it.
    pub to: String,
    /// The names of the secrets that the new host can get: those in its settings, and those that the
    /// plugin keeps for it.
    pub secrets: Vec<String>,
}

fn moved(provider: &Named, from: &str, said: &ConfigDescription, kept: Vec<String>) -> Option<Moved> {
    let to = feed_live::host_of(said.location.clone());
    let mut secrets = secret_refs_in(&said.config);
    secrets.extend(kept);
    secrets.sort();
    secrets.dedup();
    // A host that isn't known matters only where a secret can go to the new one.
    (from != to && !(from.is_empty() && secrets.is_empty())).then(|| Moved {
        provider: provider.clone(),
        from: from.to_owned(),
        to,
        secrets,
    })
}

/// What a build makes of the providers of its module.
pub struct Plan {
    /// The configuration's revision that it was made from.
    revision: i64,
    plugin: Arc<Plugin>,
    /// Every provider of the module.
    pub providers: Vec<Named>,
    /// Those that get other settings with this build's defaults, and these.
    configs: Vec<(Named, Value)>,
    /// The same, for people.
    pub changed: Vec<Changed>,
    pub moved: Vec<Moved>,
    /// Those that keep their settings, as the build refuses its own defaults for them.
    pub kept: Vec<Said>,
    /// Those whose settings the build refuses: it can't be installed.
    pub refused: Vec<Said>,
}

/// What the build says of `config`, about that very form of it.
async fn answer(plugin: &Plugin, config: &Value) -> Result<ConfigDescription, String> {
    plugin.describe(config).await;
    let normal = plugin.normalize_config(config);
    plugin.forget_refusal(config);
    normal?;
    let said = plugin
        .described(config)
        .ok_or("the plugin didn't keep its answer")?;
    Ok(said.as_ref().clone())
}

/// What the configuration's own rules have against `after`, by provider, that they didn't have before: a
/// save would be refused for it, or the next start.
fn broken(before: &Model, after: &Model, module: &str, now: jiff::Timestamp) -> Vec<Said> {
    let of_provider = |i: Issue| {
        let feed = after.feeds.get(&i.id).filter(|_| i.entity == "feed");
        let id = feed.and_then(|f| f.provider.as_ref()).unwrap_or(&i.id);
        let provider = after.feed_providers.get(id).map_or_else(
            || Named {
                id: i.id.clone(),
                name: i.id.clone(),
            },
            Named::of,
        );
        Said {
            provider,
            reason: i.message,
        }
    };
    let of_module = after.feed_providers.values().filter(|p| p.module == module);
    validate::change_errors(before, after, now)
        .into_iter()
        .chain(of_module.flat_map(|p| validate::credential_issues(after, EntityKind::FeedProvider, &p.id)))
        .map(of_provider)
        .collect()
}

/// Asks the build behind `runner` about the providers of its module.
pub async fn plan(
    state: &SharedState,
    identity: &str,
    described: &Described,
    runner: Arc<dyn Runner>,
) -> CoreResult<Plan> {
    let (model, revision) = state.config.model_at_revision().await?;
    let module = &described.module;
    // Kept apart from the one that is installed: its answers are the plan's alone so far.
    let asked = Arc::new(Plugin::new(
        identity.to_owned(),
        module.clone(),
        [],
        Ok(runner.clone()),
    ));
    let new = state.config.modules.as_of_now();
    new.downloads
        .set_plugin(asked.clone())
        .map_err(CoreError::Invalid)?;
    let mut plan = Plan {
        revision,
        plugin: asked.clone(),
        providers: vec![],
        configs: vec![],
        changed: vec![],
        moved: vec![],
        kept: vec![],
        refused: vec![],
    };
    let id = module.id.clone();
    let mut kept_secrets: HashMap<String, Vec<String>> = state
        .db
        .read(move |c| {
            let mut st = c.prepare(
                "SELECT p.id, s.name FROM provider_secrets s JOIN feed_providers p ON p.id = s.provider_id
                 WHERE p.module = ?1",
            )?;
            let mut names = HashMap::<_, Vec<_>>::new();
            for row in st.query_map([id], |r| Ok((r.get(0)?, r.get(1)?)))? {
                let (provider, name) = row?;
                names.entry(provider).or_default().push(name);
            }
            Ok::<_, CoreError>(names)
        })
        .await?;
    let providers: Vec<&FeedProviderDef> = model
        .feed_providers
        .values()
        .filter(|p| p.module == module.id)
        .collect();
    plan.providers = providers.iter().map(|p| Named::of(p)).collect();
    let mut stay = Vec::new();
    for p in &providers {
        match answer(&asked, &p.config).await {
            // It holds for the stored form: another normal form counts from the next save on.
            Ok(said) => stay.push(ConfigDescription {
                config: p.config.clone(),
                notice: None,
                ..said
            }),
            Err(reason) => plan.refused.push(Said {
                provider: Named::of(p),
                reason,
            }),
        }
    }
    let now = state.clock.now();
    let mut after = model.clone();
    after.modules = new.as_of_now();
    if plan.refused.is_empty() {
        plan.refused = broken(&model, &after, &module.id, now);
    }
    if !plan.refused.is_empty() {
        return Ok(plan);
    }
    let mut answers = Vec::new();
    for (p, stays) in providers.into_iter().zip(stay) {
        let named = Named::of(p);
        let with =
            |modules: &Catalogues| feed_live::resolve_provider_definition(modules, p).map(|d| d.config);
        let next = with(&new)
            .ok()
            .filter(|next| !with(&state.config.modules).is_ok_and(|now| now == *next));
        let next = match next {
            Some(next) => {
                let mut said = answer(&asked, &next).await;
                if let (Ok(ok), Some(def)) = (&said, after.feed_providers.get_mut(&p.id)) {
                    def.config = ok.config.clone();
                    if let Some(why) = broken(&model, &after, &module.id, now).pop() {
                        after.feed_providers.insert(p.id.clone(), p.clone());
                        said = Err(why.reason);
                    }
                }
                match said {
                    Ok(said) => Some(said).filter(|said| said.config != p.config),
                    Err(reason) => {
                        plan.kept.push(Said {
                            provider: named.clone(),
                            reason,
                        });
                        None
                    }
                }
            }
            None => None,
        };
        let from = feed_live::destination(&state.config.modules, p);
        let kept = kept_secrets.remove(&p.id).unwrap_or_default();
        plan.moved
            .extend(moved(&named, &from, next.as_ref().unwrap_or(&stays), kept));
        answers.push(stays);
        if let Some(said) = next {
            plan.changed.push(Changed {
                provider: named.clone(),
                settings: settings(&p.config, &said.config),
            });
            plan.configs.push((named, said.config.clone()));
            answers.push(said);
        }
    }
    plan.plugin = Arc::new(Plugin::new(
        identity.to_owned(),
        module.clone(),
        answers,
        Ok(runner),
    ));
    Ok(plan)
}

/// The uploaded file behind a plan.
#[derive(Clone, Debug)]
pub struct Upload {
    pub identity: String,
    pub described: Described,
    pub file_name: String,
    pub size: u64,
}

/// Puts `installed` in the place of what runs the module now.
pub async fn install(
    state: &SharedState,
    upload: &Upload,
    installed: Arc<Installed>,
    actor: &Actor,
) -> CoreResult<Plan> {
    for _ in 0..PLANS {
        let plan = plan(state, &upload.identity, &upload.described, installed.clone()).await?;
        if let Some(said) = plan.refused.first() {
            return Err(refused(said));
        }
        if commit(state, &plan, upload, actor).await? {
            state.feeds.reload(state).await;
            return Ok(plan);
        }
    }
    Err(CoreError::ConflictCode(
        "configuration_changed",
        "the configuration kept changing while the plugin checked it: try again".into(),
    ))
}

pub fn refused(said: &Said) -> CoreError {
    CoreError::ConflictCode(
        "plugin_refuses",
        format!(
            "the plugin refuses the settings of {:?}: {}",
            said.provider.name, said.reason
        ),
    )
}

/// Stores the plan and changes the registry; `false`, with nothing changed, if the configuration did since.
async fn commit(state: &SharedState, plan: &Plan, upload: &Upload, actor: &Actor) -> CoreResult<bool> {
    let now = state.clock.now();
    let (revision, plugin, changed) = (plan.revision, plan.plugin.clone(), plan.configs.clone());
    let (upload, actor, alerts) = (upload.clone(), actor.clone(), state.alerts.clone());
    let old = state.config.modules.as_of_now();
    let registry = state.config.modules.downloads.clone();
    let (after_commit, noted) = (plan.plugin.clone(), alerts.clone());
    let done = state
        .config
        .change_settings(
            move |tx| {
                if crate::config::store::revision(tx)? != revision {
                    return Ok(None);
                }
                let before = crate::config::store::load_selected(tx, None, &old).map_err(CoreError::Other)?;
                let mut after = before.clone();
                after.modules = old.as_of_now();
                after
                    .modules
                    .downloads
                    .set_plugin(plugin.clone())
                    .map_err(CoreError::Invalid)?;
                let replaced = write_row(tx, &upload, now)?;
                store(tx, now, &actor, &before, &mut after, &plugin, changed).map_err(CoreError::Other)?;
                let d = &upload.described;
                let diff = json!({
                    "op": if replaced.is_some() { "update" } else { "create" },
                    "version": d.version, "replaces": replaced, "file": upload.file_name,
                    "blake3": upload.identity,
                });
                journal(tx, now, &actor, &d.module.id, diff)?;
                crate::config::change::bump_revision(tx)?;
                let mut changes = Changes::default();
                alerts.raise_in(tx, &uploaded(&upload), &mut changes)?;
                Ok(Some(changes))
            },
            move |done| {
                let Some(changes) = done else { return Ok(()) };
                let set = registry.set_plugin(after_commit).map_err(CoreError::Invalid);
                noted.committed(changes);
                set
            },
        )
        .await?;
    let Some(changes) = done else { return Ok(false) };
    state.alerts.announce(changes);
    Ok(true)
}

fn uploaded(upload: &Upload) -> RaiseSpec {
    let (module, version) = (&upload.described.module.id, &upload.described.version);
    RaiseSpec::new(
        "plugin_uploaded",
        Severity::Warning,
        format!("plugin_uploaded:{module}"),
        format!("Plugin {module} {version} was uploaded"),
        json!({"module": module, "version": version, "file": upload.file_name}),
    )
}

/// Returns the version that was there before.
fn write_row(tx: &Transaction<'_>, u: &Upload, now: jiff::Timestamp) -> CoreResult<Option<String>> {
    let module = &u.described.module.id;
    let before = tx
        .query_row(
            "SELECT version FROM plugins WHERE module = ?1 AND NOT removed",
            [module],
            |r| r.get(0),
        )
        .optional()?;
    let description = serde_json::to_string(&u.described.module).map_err(anyhow::Error::from)?;
    tx.execute(
        "INSERT INTO plugins(module, identity, description_json, version, protocol, file_name, size,
            uploaded_at, core_release) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(module) DO UPDATE SET identity = excluded.identity,
            description_json = excluded.description_json, version = excluded.version,
            protocol = excluded.protocol, file_name = excluded.file_name, size = excluded.size,
            uploaded_at = excluded.uploaded_at, core_release = excluded.core_release, removed = 0",
        params![
            module,
            u.identity,
            description,
            u.described.version,
            PROTOCOL,
            u.file_name,
            i64::try_from(u.size).unwrap_or(i64::MAX),
            crate::util::ts(&now),
            picket_api::release_version(),
        ],
    )?;
    Ok(before)
}

/// The build's answers, and the configurations that change with it.
fn store(
    tx: &Transaction<'_>,
    now: jiff::Timestamp,
    actor: &Actor,
    before: &Model,
    after: &mut Model,
    plugin: &Plugin,
    changed: Vec<(Named, Value)>,
) -> anyhow::Result<()> {
    for p in before.feed_providers.values().filter(|p| p.module == plugin.id()) {
        let (identity, answer) = crate::modules::plugins::row_of(&after.modules, p)?;
        tx.execute(
            "UPDATE feed_providers SET plugin_identity = ?2, plugin_answer_json = ?3 WHERE id = ?1",
            params![p.id, identity, answer],
        )?;
    }
    for (p, config) in changed {
        if let Some(def) = after.feed_providers.get_mut(&p.id) {
            def.config = config;
            crate::config::change::persist_feed_provider(tx, now, before, after, &p.id)?;
            let kind = EntityKind::FeedProvider;
            crate::config::change::journal_diff(tx, now, actor, before, after, kind, &p.id)?;
        }
    }
    Ok(())
}

pub fn journal(
    tx: &Transaction<'_>,
    now: jiff::Timestamp,
    actor: &Actor,
    module: &str,
    mut diff: Value,
) -> rusqlite::Result<()> {
    if let Some(d) = diff.as_object_mut() {
        d.insert("source".into(), Value::String(actor.source.clone()));
    }
    tx.execute(
        "INSERT INTO config_changes(at, source_ip, entity, entity_id, diff_json) VALUES (?1, ?2, 'plugin', ?3, ?4)",
        params![crate::util::ts(&now), actor.ip, module, diff.to_string()],
    )?;
    Ok(())
}

/// Removes the program of `module`. Its providers wait from now on: `expected` are those that the person
/// was told of, and any other one stops the removal.
pub async fn remove(
    state: &SharedState,
    module: &str,
    expected: &[String],
    actor: &Actor,
) -> CoreResult<Vec<Named>> {
    let now = state.clock.now();
    let modules = state.config.modules.clone();
    let registry = state.config.modules.downloads.clone();
    let (actor, expected, id) = (actor.clone(), expected.to_vec(), module.to_owned());
    let (providers, _) = state
        .config
        .change_settings(
            move |tx| {
                let model =
                    crate::config::store::load_selected(tx, None, &modules).map_err(CoreError::Other)?;
                let providers: Vec<Named> = model
                    .feed_providers
                    .values()
                    .filter(|p| p.module == id)
                    .map(Named::of)
                    .collect();
                if let Some(p) = providers.iter().find(|p| !expected.contains(&p.id)) {
                    return Err(CoreError::ConflictCode(
                        "in_use",
                        format!("the provider {:?} uses the plugin too: look at it again", p.name),
                    ));
                }
                let version: Option<String> = tx
                    .query_row(
                        "SELECT version FROM plugins WHERE module = ?1 AND NOT removed",
                        [&id],
                        |r| r.get(0),
                    )
                    .optional()?;
                let version = version.ok_or_else(|| CoreError::NotFound(format!("no plugin {id:?}")))?;
                if providers.is_empty() {
                    tx.execute("DELETE FROM plugins WHERE module = ?1", [&id])?;
                } else {
                    tx.execute("UPDATE plugins SET removed = 1 WHERE module = ?1", [&id])?;
                }
                journal(tx, now, &actor, &id, json!({"op": "delete", "version": version}))?;
                crate::config::change::bump_revision(tx)?;
                Ok((providers, id))
            },
            move |(providers, id)| {
                if providers.is_empty() {
                    registry.remove_plugin(id);
                } else if let Some(plugin) = registry.plugin(id) {
                    let waits = Arc::new(plugin.without_program(removed(id)));
                    registry.set_plugin(waits).map_err(CoreError::Invalid)?;
                }
                Ok(())
            },
        )
        .await?;
    state.feeds.reload(state).await;
    Ok(providers)
}

/// Forgets the removed plugins that no provider names any more.
pub async fn forget_removed(state: &SharedState) -> CoreResult<()> {
    const UNUSED: &str = "removed AND module NOT IN (SELECT module FROM feed_providers)";
    let any = state
        .db
        .read(|c| {
            let sql = format!("SELECT EXISTS (SELECT 1 FROM plugins WHERE {UNUSED})");
            Ok::<bool, CoreError>(c.query_row(&sql, [], |r| r.get(0))?)
        })
        .await?;
    if !any {
        return Ok(());
    }
    let registry = state.config.modules.downloads.clone();
    let forget = |tx: &Transaction<'_>| {
        let mut st = tx.prepare(&format!("DELETE FROM plugins WHERE {UNUSED} RETURNING module"))?;
        let gone = st.query_map([], |r| r.get(0))?;
        Ok(gone.collect::<rusqlite::Result<Vec<String>>>()?)
    };
    let gone = state.config.change_settings(forget, move |gone| {
        for module in gone {
            registry.remove_plugin(module);
        }
        Ok(())
    });
    gone.await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_move_names_every_secret_and_a_host_that_isnt_known() {
        let provider = Named {
            id: "list".into(),
            name: "The list".into(),
        };
        let move_of = |from: &str, to: &str, config: Value, kept: &[&str]| {
            let said = json!({"config": config, "location": to, "epoch_key": "", "pause_scope": "",
                "can_list": false, "fixed_file": null, "default_files": []});
            let said = serde_json::from_value(said).unwrap();
            let kept = kept.iter().map(|k| (*k).to_owned()).collect();
            moved(&provider, from, &said, kept).map(|m| (m.from, m.to, m.secrets))
        };
        let keyed = || json!({"key": "${secret:key}"});
        let found = |from: &str, to: &str, secrets: &[&str]| {
            let secrets = secrets.iter().map(|s| (*s).to_owned()).collect();
            Some((from.to_owned(), to.to_owned(), secrets))
        };
        let to = "https://b.example/list";
        assert_eq!(move_of("a.example", "https://a.example/x", keyed(), &[]), None);
        assert_eq!(
            move_of("a.example", to, keyed(), &["token"]),
            found("a.example", "b.example", &["key", "token"])
        );
        assert_eq!(
            move_of("a.example", to, json!({}), &[]),
            found("a.example", "b.example", &[])
        );
        assert_eq!(move_of("", to, keyed(), &[]), found("", "b.example", &["key"]));
        assert_eq!(move_of("", to, json!({}), &[]), None);
        assert_eq!(
            move_of("a.example", "", keyed(), &[]),
            found("a.example", "", &["key"])
        );
        assert_eq!(move_of("", "", keyed(), &[]), None);
    }
}
