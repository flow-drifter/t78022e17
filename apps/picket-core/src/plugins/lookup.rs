//! Changing the program behind a lookup module: an upload, another build, a removal. The same steps as for a
//! download module ([`super::switch`]): a plan outside any transaction, one transaction, and the registry right
//! after the commit. A lookup under way ends with the program it began with.
//!
//! A lookup plugin doesn't say which hosts it asks, so nothing here names one that a provider moves to.

use std::sync::Arc;
use std::time::Duration;

use picket_download::process::PROTOCOL;
use picket_lookup::plugin::{ConfigDescription, ModuleDescription, Plugin, Runner};
use rusqlite::{OptionalExtension, Transaction, params};
use serde_json::{Value, json};

use super::switch::{By, Changed, Named, Said, Setting, journal, refused, settings};
use crate::config::model::{LookupProviderDef, Model};
use crate::config::{Actor, EntityKind, live, validate};
use crate::error::{CoreError, CoreResult};
use crate::modules::Catalogues;
use crate::modules::lookup_plugins::{asked, row_of};
use crate::modules::plugins::{removed, switched_off};
use crate::state::SharedState;

/// How often a plan is made anew because the configuration changed meanwhile.
const PLANS: usize = 3;
const FOLLOWED: Duration = Duration::from_secs(10);

pub(super) fn named(p: &LookupProviderDef) -> Named {
    Named {
        id: p.id.clone(),
        name: p.name.clone(),
    }
}

/// The uploaded file behind a plan.
#[derive(Clone, Debug)]
pub struct Upload {
    pub identity: String,
    pub module: ModuleDescription,
    pub version: String,
    pub file_name: String,
    pub size: u64,
}

/// What a build makes of the providers of its module.
pub struct Plan {
    /// The configuration's revision that it was made from.
    revision: i64,
    plugin: Arc<Plugin>,
    /// Every provider of the module.
    pub providers: Vec<Named>,
    /// The providers whose rows change: those that get other settings with this build's defaults, and those that keep
    /// the defaults of the build before as settings of their own.
    edited: Vec<LookupProviderDef>,
    /// The same, for people.
    pub changed: Vec<Changed>,
    /// Those that keep their settings, as the build refuses its own defaults for them.
    pub kept: Vec<Said>,
    /// Those whose settings the build refuses: it can't be installed.
    pub refused: Vec<Said>,
}

async fn answer(plugin: &Plugin, config: &Value) -> Result<Arc<ConfigDescription>, String> {
    use picket_lookup::LookupModule as _;
    let config = asked(config);
    plugin.describe(&config).await;
    plugin.keep(&config);
    let accepted = plugin.validate(&config);
    plugin.forget_refusal(&config);
    accepted?;
    plugin
        .described(&config)
        .ok_or_else(|| "the plugin didn't keep its answer".into())
}

/// What the configuration's own rules have against `after` that they didn't have before: a save would be refused
/// for it, or the next start.
fn broken(before: &Model, after: &Model, module: &str, now: jiff::Timestamp) -> Option<Said> {
    let of_module = after.lookup_providers.values().filter(|p| p.module == module);
    let issue = validate::change_errors(before, after, now)
        .into_iter()
        .chain(of_module.flat_map(|p| validate::credential_issues(after, EntityKind::LookupProvider, &p.id)))
        .next()?;
    let provider = after.lookup_providers.get(&issue.id).map_or_else(
        || Named {
            id: issue.id.clone(),
            name: issue.id.clone(),
        },
        named,
    );
    Some(Said {
        provider,
        reason: issue.message,
    })
}

/// Asks the build behind `runner` about the providers of its module.
pub async fn plan(
    state: &SharedState,
    identity: &str,
    module: &ModuleDescription,
    runner: Arc<dyn Runner>,
) -> CoreResult<Plan> {
    let (model, revision) = state.config.model_at_revision().await?;
    // Kept apart from the one that is installed: its answers are the plan's alone so far.
    let stand_in = |answers| {
        Arc::new(Plugin::new(
            identity.to_owned(),
            module.clone(),
            answers,
            Ok(runner.clone()),
        ))
    };
    let new_one = stand_in(Vec::new());
    let new = state.config.modules.as_of_now();
    new.lookups
        .set_plugin(new_one.clone())
        .map_err(CoreError::Invalid)?;
    let providers: Vec<&LookupProviderDef> = model
        .lookup_providers
        .values()
        .filter(|p| p.module == module.id)
        .collect();
    let mut plan = Plan {
        revision,
        plugin: new_one.clone(),
        providers: providers.iter().map(|p| named(p)).collect(),
        edited: vec![],
        changed: vec![],
        kept: vec![],
        refused: vec![],
    };
    let mut answers = Vec::new();
    for p in &providers {
        match answer(&new_one, &p.config).await {
            Ok(said) => answers.push((asked(&p.config), said)),
            Err(reason) => plan.refused.push(Said {
                provider: named(p),
                reason,
            }),
        }
    }
    let now = state.clock.now();
    let mut after = model.clone();
    after.modules = new.as_of_now();
    if plan.refused.is_empty() {
        plan.refused.extend(broken(&model, &after, &module.id, now));
    }
    if !plan.refused.is_empty() {
        return Ok(plan);
    }
    for p in providers {
        let with = |modules| live::resolve_definition(modules, p).map(|d| d.config);
        let Ok(next) = with(&new) else { continue };
        if next == p.config || with(&state.config.modules).is_ok_and(|now| now == next) {
            continue;
        }
        let mut said = answer(&new_one, &next).await;
        if let (Ok(_), Some(def)) = (&said, after.lookup_providers.get_mut(&p.id)) {
            def.config = next.clone();
            if let Some(why) = broken(&model, &after, &module.id, now) {
                after.lookup_providers.insert(p.id.clone(), p.clone());
                said = Err(why.reason);
            }
        }
        match said {
            Ok(said) => {
                answers.push((asked(&next), said));
                plan.changed.push(Changed {
                    provider: named(p),
                    settings: settings(&p.config, &next),
                });
                plan.edited.push(LookupProviderDef {
                    config: next,
                    ..p.clone()
                });
            }
            Err(reason) => {
                let kept = settings(&p.config, &next);
                plan.edited.push(with_its_own(&new_one, &new, p, &kept).await);
                plan.kept.push(Said {
                    provider: named(p),
                    reason,
                });
            }
        }
    }
    plan.plugin = stand_in(answers);
    Ok(plan)
}

/// `p` with the values that it keeps set by itself. Otherwise its next save would take the defaults that the build
/// refuses, whatever it changes. A setting that it doesn't have is null then, but for one that the build doesn't
/// take that way.
async fn with_its_own(
    plugin: &Plugin,
    modules: &Catalogues,
    p: &LookupProviderDef,
    kept: &[Setting],
) -> LookupProviderDef {
    let has = |key: &str| p.config.get(key).is_some();
    let missing: Vec<&str> = kept.iter().map(|s| &*s.key).filter(|k| !has(k)).collect();
    let with = |nulls: &[&str]| {
        let mut stored = live::stored_of(p);
        if let Some(stored) = stored.as_object_mut() {
            let config = stored.entry("config").or_insert_with(|| json!({}));
            for setting in kept {
                if has(&setting.key) || nulls.contains(&&*setting.key) {
                    config[&setting.key] = setting.old.clone();
                }
            }
        }
        LookupProviderDef {
            stored: Some(stored),
            ..p.clone()
        }
    };
    let all_but = |out: &&str| missing.iter().copied().filter(|k| k != out).collect::<Vec<_>>();
    // Each is a question to the build: one, and one more for each setting that is missing beside another.
    let others = missing.iter().map(all_but).filter(|nulls| !nulls.is_empty());
    for nulls in std::iter::once(missing.clone()).chain(others) {
        let next = with(&nulls);
        if let Ok(resolved) = live::resolve_definition(modules, &next)
            && answer(plugin, &resolved.config).await.is_ok()
        {
            return next;
        }
    }
    with(&[])
}

/// Puts the build behind `runner` in the place of what runs the module now.
pub async fn install(
    state: &SharedState,
    upload: &Upload,
    runner: Arc<dyn Runner>,
    by: &By,
) -> CoreResult<()> {
    for _ in 0..PLANS {
        let plan = plan(state, &upload.identity, &upload.module, runner.clone()).await?;
        if let Some(said) = plan.refused.first() {
            return Err(refused(said));
        }
        if commit(state, plan, upload, by).await? {
            followed(state).await;
            return Ok(());
        }
    }
    Err(CoreError::ConflictCode(
        "configuration_changed",
        "the configuration kept changing while the plugin checked it: try again".into(),
    ))
}

/// Waits until the lookup clients have the module as it is now. They follow the configuration by themselves.
pub(super) async fn followed(state: &SharedState) {
    if !state.lookups.reloaded(state, FOLLOWED).await {
        tracing::warn!("the lookup providers haven't taken over the plugin yet");
    }
}

/// Stores the plan and changes the registry; `false`, with nothing changed, if the configuration did since.
async fn commit(state: &SharedState, plan: Plan, upload: &Upload, by: &By) -> CoreResult<bool> {
    let now = state.clock.now();
    let (upload, by) = (upload.clone(), by.clone());
    let old = state.config.modules.as_of_now();
    let registry = state.config.modules.lookups.clone();
    let (after_commit, switched) = (plan.plugin.clone(), upload.module.id.clone());
    let done = state
        .config
        .change_settings(
            move |tx| {
                if crate::config::store::revision(tx)? != plan.revision {
                    return Ok(None);
                }
                let module = &upload.module.id;
                let had: Option<(String, bool)> = tx
                    .query_row(
                        "SELECT identity, off FROM plugins WHERE module = ?1",
                        [module],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                let off = had.as_ref().is_some_and(|(_, off)| *off);
                let (actor, uploaded) = match by {
                    By::Upload(actor) => (actor, true),
                    By::On(actor) if had == Some((upload.identity.clone(), true)) => (actor, false),
                    // A start gives no lookup plugin its place back: it never loses it.
                    By::On(_) | By::Back => {
                        return Err(CoreError::NotFound(format!("the plugin {module:?} has changed")));
                    }
                };
                let before = crate::config::store::load_selected(tx, None, &old).map_err(CoreError::Other)?;
                let mut after = before.clone();
                after.modules = old.as_of_now();
                let new = &after.modules.lookups;
                new.set_plugin(plan.plugin.clone()).map_err(CoreError::Invalid)?;
                let stays_off = uploaded && off;
                if uploaded {
                    let replaced = write_row(tx, &upload, now)?;
                    journal_upload(tx, now, &actor, &upload, replaced, stays_off)?;
                } else {
                    super::off::write_on(tx, now, &actor, module, &upload.version)?;
                }
                store(
                    tx,
                    now,
                    &actor,
                    &before,
                    &mut after,
                    &upload.module.id,
                    plan.edited,
                )
                .map_err(CoreError::Other)?;
                crate::config::change::bump_revision(tx)?;
                Ok(Some(stays_off))
            },
            move |done| {
                let plugin = match done {
                    None => return Ok(()),
                    Some(false) => after_commit,
                    Some(true) => {
                        let why = switched_off(&switched);
                        Arc::new(after_commit.without_program(why))
                    }
                };
                registry.set_plugin(plugin).map_err(CoreError::Invalid)
            },
        )
        .await?;
    Ok(done.is_some())
}

fn journal_upload(
    tx: &Transaction<'_>,
    now: jiff::Timestamp,
    actor: &Actor,
    upload: &Upload,
    replaced: Option<String>,
    off: bool,
) -> CoreResult<()> {
    let diff = json!({
        "op": if replaced.is_some() { "update" } else { "create" },
        "version": upload.version, "replaces": replaced, "file": upload.file_name,
        "blake3": upload.identity, "off": off,
    });
    Ok(journal(tx, now, actor, "plugin", &upload.module.id, diff)?)
}

/// Returns the version that was there before.
fn write_row(tx: &Transaction<'_>, u: &Upload, now: jiff::Timestamp) -> CoreResult<Option<String>> {
    let before = tx
        .query_row(
            "SELECT version FROM plugins WHERE module = ?1 AND NOT removed",
            [&u.module.id],
            |r| r.get(0),
        )
        .optional()?;
    let description = serde_json::to_string(&u.module).map_err(anyhow::Error::from)?;
    tx.execute(
        "INSERT OR REPLACE INTO plugins(module, kind, identity, description_json, version, protocol, file_name,
            size, uploaded_at, core_release, off) VALUES (?1, 'lookup', ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9,
            COALESCE((SELECT off FROM plugins WHERE module = ?1), 0))",
        params![
            u.module.id,
            u.identity,
            description,
            u.version,
            PROTOCOL,
            u.file_name,
            i64::try_from(u.size).unwrap_or(i64::MAX),
            crate::util::ts(&now),
            picket_api::release_version(),
        ],
    )?;
    Ok(before)
}

/// The build's answers, and the providers that change with it.
fn store(
    tx: &Transaction<'_>,
    now: jiff::Timestamp,
    actor: &Actor,
    before: &Model,
    after: &mut Model,
    module: &str,
    edited: Vec<LookupProviderDef>,
) -> anyhow::Result<()> {
    for p in before.lookup_providers.values().filter(|p| p.module == module) {
        let (identity, answer) = row_of(&after.modules, module, &p.config)?;
        tx.execute(
            "UPDATE lookup_providers SET plugin_identity = ?2, plugin_answer_json = ?3 WHERE id = ?1",
            params![p.id, identity, answer],
        )?;
    }
    for mut p in edited {
        let id = p.id.clone();
        // A flush and a self-test can have come since the plan: they don't raise the revision.
        if let Some(now) = before.lookup_providers.get(&id) {
            p.cache_generation.clone_from(&now.cache_generation);
            p.last_self_test.clone_from(&now.last_self_test);
        }
        crate::config::store::write_provider(tx, &after.modules, &p)?;
        after.lookup_providers.insert(id.clone(), p);
        crate::config::change::journal_diff(tx, now, actor, before, after, EntityKind::LookupProvider, &id)?;
    }
    Ok(())
}

/// Removes the program of `module`; see [`super::switch::remove`].
pub async fn remove(
    state: &SharedState,
    module: &str,
    expected: &[String],
    actor: &Actor,
) -> CoreResult<Vec<Named>> {
    let now = state.clock.now();
    let modules = state.config.modules.clone();
    let registry = state.config.modules.lookups.clone();
    let (actor, expected, id) = (actor.clone(), expected.to_vec(), module.to_owned());
    let (providers, _) = state
        .config
        .change_settings(
            move |tx| {
                let model =
                    crate::config::store::load_selected(tx, None, &modules).map_err(CoreError::Other)?;
                let of_module = model.lookup_providers.values().filter(|p| p.module == id);
                let providers: Vec<Named> = of_module.map(named).collect();
                super::switch::remove_row(tx, now, &actor, &id, &providers, &expected)?;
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
    followed(state).await;
    Ok(providers)
}
