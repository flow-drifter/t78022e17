//! Changing the program behind a module: an upload, another build, a removal.
//!
//! 1. **Plan**, outside any transaction: the new build is asked about each provider's configuration as it
//!    is stored. One that it refuses ends the change. Where it has other defaults than the build before,
//!    it is asked about the configuration that the provider gets with them too; if it refuses that, the
//!    provider keeps the one it has, and the values that differ become its own.
//! 2. **Commit**, in one transaction: the plugin's row, its answers, and the configurations that change,
//!    as edits of their source. If the configuration changed since the plan, the plan is made again.
//! 3. The registry changes on the database's writer right after the commit, so that no save comes between
//!    the two. Checks under way end with the program they began with.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use picket_download::plugin::Declined;
use picket_download::process::{Described, PROTOCOL};
use picket_download::{ConfigDescription, DownloadModule, Plugin, Registry, Runner};
use rusqlite::{OptionalExtension, Transaction, params};
use serde_json::{Value, json};

use crate::alerts::Changes;
use crate::config::model::{FeedProviderDef, Model, secret_refs_in};
use crate::config::{Actor, EntityKind, Issue, feed_live, layers, validate};
use crate::error::{CoreError, CoreResult};
use crate::modules::Catalogues;
use crate::modules::built_in;
use crate::modules::plugins::{Kind, removed};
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

pub fn settings(old: &Value, new: &Value) -> Vec<Setting> {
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

/// `kept`: the names of the secrets that the module stored itself.
pub fn moved(provider: &Named, from: &str, to: String, config: &Value, kept: Vec<String>) -> Option<Moved> {
    let mut secrets = secret_refs_in(config);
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
    /// The secrets that the module keeps for its providers, which have no part in the revision.
    kept_secrets: HashMap<String, Vec<String>>,
    plugin: Arc<Plugin>,
    /// Every provider of the module.
    pub providers: Vec<Named>,
    /// Those that change, as they are stored then.
    edited: Vec<FeedProviderDef>,
    /// Those that get other settings with this build's defaults, and these.
    pub changed: Vec<Changed>,
    pub moved: Vec<Moved>,
    /// Those that keep their settings, as the build refuses its own defaults for them.
    pub kept: Vec<Said>,
    /// Those whose settings the build refuses: it can't be installed.
    pub refused: Vec<Said>,
    /// Those for which the build gave no answer about its own defaults. They keep their settings, and go on
    /// following the defaults once it does.
    pub unanswered: Vec<Said>,
}

impl Plan {
    /// Why somebody who waits for it has to try again, or can't install the build.
    pub fn stops(&self) -> CoreResult<()> {
        match (self.refused.first(), self.unanswered.first()) {
            (Some(said), _) => Err(refused(said)),
            (_, Some(said)) => Err(unanswered(said)),
            _ => Ok(()),
        }
    }
}

/// What the build says of `config`, about that very form of it.
async fn answer(plugin: &Plugin, config: &Value) -> Result<ConfigDescription, Declined> {
    plugin.describe(config).await;
    plugin.keep(config);
    let said = plugin.answer(config);
    plugin.forget_refusal(config);
    let none = || Declined::Unanswered("the plugin didn't keep its answer".into());
    Ok(said.ok_or_else(none)??.as_ref().clone())
}

/// What a provider with `config` can store, beside what it has `stored`, so that it keeps its settings where `next`
/// has others: in the order in which a build is to be asked about them. A setting that it doesn't have is null
/// then, or the whole object that it is in if that is missing too, but for one that the build doesn't take that way.
/// The last form does without any null.
pub fn its_own(config: &Value, mut stored: Value, next: &Value) -> impl Iterator<Item = Value> {
    let mut missing = Vec::new();
    if let Some(stored) = stored.as_object_mut() {
        let own = stored.entry("config").or_insert_with(|| json!({}));
        for path in layers::leaf_paths(config)
            .into_iter()
            .chain(layers::leaf_paths(next))
        {
            match layers::at(config, &path) {
                has if has == layers::at(next, &path) => {}
                Some(value) => layers::put(own, &path, Some(value.clone())),
                // Without the setting, but for one below a value that stays.
                None if layers::covers(config, &path) => {}
                None => missing.push(path),
            }
        }
    }
    // The highest part of `path` that `config` doesn't have.
    let whole = |path: &String| {
        let ends = path.match_indices('.').map(|(i, _)| &path[..i]);
        let mut parts = ends.chain([path.as_str()]);
        parts.find(|p| layers::at(config, p).is_none()).map(str::to_owned)
    };
    let objects: BTreeSet<String> = missing.iter().filter_map(whole).collect();
    let objects: Vec<_> = objects.into_iter().collect();
    // All of them, and all but each one if there are others.
    let forms = |paths: &[String]| -> Vec<Vec<String>> {
        let but = |out| {
            paths
                .iter()
                .filter(move |path| Some(*path) != out)
                .cloned()
                .collect()
        };
        let outs = paths.iter().filter(|_| paths.len() > 1).map(Some);
        std::iter::once(None).chain(outs).map(but).collect()
    };
    let mut nulls = forms(&missing);
    if objects != missing {
        nulls.extend(forms(&objects));
    }
    if !missing.is_empty() {
        nulls.push(Vec::new());
    }
    nulls.into_iter().map(move |nulls| {
        let mut stored = stored.clone();
        for path in &nulls {
            layers::put(&mut stored["config"], path, Some(Value::Null));
        }
        stored
    })
}

/// `p` with the values that it runs with set by itself where the build's defaults, in `next`, are others. Otherwise
/// its next save would take the defaults that the build refuses, whatever it changes. `None` if the build takes no
/// form that stays on `host`: nobody is asked before its next save sends its secrets where that leads. The error
/// says why the build didn't answer: then nothing is known of it.
async fn with_its_own(
    plugin: &Plugin,
    modules: &Catalogues,
    p: &FeedProviderDef,
    next: &Value,
    host: &str,
) -> Result<Option<FeedProviderDef>, String> {
    let mut edited = p.clone();
    for stored in its_own(&p.config, feed_live::stored_of_provider(p), next) {
        edited.stored = Some(stored);
        let Ok(resolved) = feed_live::resolve_provider_definition(modules, &edited) else {
            continue;
        };
        match answer(plugin, &resolved.config).await {
            Ok(said) if feed_live::host_of(said.location.clone()) == host => return Ok(Some(edited)),
            Ok(_) | Err(Declined::Refused(_)) => {}
            Err(Declined::Unanswered(why)) => return Err(why),
        }
    }
    Ok(None)
}

/// What the configuration's own rules have against `after`, by provider, that they didn't have before: a
/// save would be refused for it, or the next start.
pub fn broken(before: &Model, after: &Model, module: &str, now: jiff::Timestamp) -> Vec<Said> {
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
        kept_secrets: HashMap::new(),
        plugin: asked.clone(),
        providers: vec![],
        edited: vec![],
        changed: vec![],
        moved: vec![],
        kept: vec![],
        refused: vec![],
        unanswered: vec![],
    };
    let id = module.id.clone();
    let mut kept_secrets = state
        .db
        .read(move |c| built_in::kept_secrets(c, &id).map_err(CoreError::Other))
        .await?;
    plan.kept_secrets.clone_from(&kept_secrets);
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
            Err(why) => plan.refused.push(Said {
                provider: Named::of(p),
                reason: why.to_string(),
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
                        said = Err(Declined::Refused(why.reason));
                    }
                }
                match said {
                    Ok(said) => Some(said).filter(|said| said.config != p.config),
                    Err(why) => {
                        let host = feed_live::host_of(stays.location.clone());
                        let (provider, reason) = (named.clone(), why.to_string());
                        let own = match why {
                            Declined::Refused(_) => with_its_own(&asked, &new, p, &next, &host).await,
                            Declined::Unanswered(why) => Err(why),
                        };
                        match own {
                            Ok(own) => {
                                plan.edited.extend(own);
                                plan.kept.push(Said { provider, reason });
                            }
                            Err(reason) => plan.unanswered.push(Said { provider, reason }),
                        }
                        None
                    }
                }
            }
            None => None,
        };
        let from = feed_live::destination(&state.config.modules, p);
        let kept = kept_secrets.remove(&p.id).unwrap_or_default();
        let said = next.as_ref().unwrap_or(&stays);
        let to = feed_live::host_of(said.location.clone());
        plan.moved.extend(moved(&named, &from, to, &said.config, kept));
        answers.push(stays);
        if let Some(said) = next {
            plan.changed.push(Changed {
                provider: named,
                settings: settings(&p.config, &said.config),
            });
            plan.edited.push(FeedProviderDef {
                config: said.config.clone(),
                ..p.clone()
            });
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

/// How `version` compares with what has the module now: the plugin in version `installed`, or the built-in
/// module, which has Core's. The outer `None`: there is none yet.
#[expect(clippy::option_option, reason = "no module, or a version that has no order")]
fn compared(
    version: &str,
    installed: Option<&str>,
    modules: &Registry,
    module: &str,
) -> Option<Option<Ordering>> {
    let core = picket_api::release_version();
    let now = match modules.plugin(module) {
        Some(_) => installed,
        None => modules.has_built_in(module).then_some(core),
    };
    Some(picket_version::compare_versions(version, now?))
}

/// Whether `version` is lower than that.
pub fn is_older(version: &str, installed: Option<&str>, modules: &Registry, module: &str) -> bool {
    compared(version, installed, modules, module) == Some(Some(Ordering::Less))
}

/// The uploaded file behind a plan.
#[derive(Clone, Debug)]
pub struct Upload {
    pub identity: String,
    pub described: Described,
    pub file_name: String,
    pub size: u64,
    /// The providers whose secrets go to another host with it, and to which, as somebody was told.
    pub told: Told,
}

/// Providers by id, and the host that somebody knows their secrets go to.
pub type Told = BTreeMap<String, String>;

pub fn telling(moved: &[Moved]) -> Told {
    let sending = moved.iter().filter(|m| !m.secrets.is_empty());
    sending.map(|m| (m.provider.id.clone(), m.to.clone())).collect()
}

/// The first provider whose secrets would go to another host than somebody was `told`.
pub fn untold<'a>(moved: &'a [Moved], told: &Told) -> Option<&'a Moved> {
    let mut sending = moved.iter().filter(|m| !m.secrets.is_empty());
    sending.find(|m| told.get(&m.provider.id) != Some(&m.to))
}

pub fn named_host(host: &str) -> &str {
    if host.is_empty() { "an unknown host" } else { host }
}

/// Who puts a plugin in the place of what runs its module.
#[derive(Clone, Debug)]
pub enum By {
    /// Somebody uploaded it. If the module's plugin is switched off, the new one is too.
    Upload(Actor),
    /// Somebody switched it on: its row has it already.
    On(Actor),
    /// A start of Core gives it the place back that its row says it has.
    Back,
}

/// Whether the row of `module` has the build `identity`, and nobody switched it off or removed it.
fn names_it(c: &rusqlite::Connection, module: &str, identity: &str) -> rusqlite::Result<bool> {
    c.query_row(
        "SELECT EXISTS (SELECT 1 FROM plugins WHERE module = ?1 AND identity = ?2 AND NOT off AND NOT removed)",
        [module, identity],
        |r| r.get(0),
    )
}

async fn waits_for_its_place(state: &SharedState, upload: &Upload) -> CoreResult<bool> {
    let (module, identity) = (upload.described.module.id.clone(), upload.identity.clone());
    let read = move |c: &rusqlite::Connection| Ok::<_, CoreError>(names_it(c, &module, &identity)?);
    state.db.read(move |c| read(c)).await
}

/// Puts `installed` in the place of what runs the module now.
pub async fn install(
    state: &SharedState,
    upload: &Upload,
    installed: Arc<Installed>,
    by: &By,
) -> CoreResult<Plan> {
    for _ in 0..PLANS {
        // Each plan starts the plugin.
        if matches!(by, By::Back) && !waits_for_its_place(state, upload).await? {
            return Err(CoreError::NotFound("the plugin has changed".into()));
        }
        let plan = plan(state, &upload.identity, &upload.described, installed.clone()).await?;
        // At a start nobody waits for it: the next one asks again.
        if !matches!(by, By::Back) {
            plan.stops()?;
        }
        if let Some(said) = plan.refused.first() {
            return Err(refused(said));
        }
        if let Some(m) = untold(&plan.moved, &upload.told) {
            return Err(CoreError::ConflictCode(
                "configuration_changed",
                format!(
                    "with the plugin, {:?} would send its secrets to {} now: look at it again to agree to that",
                    m.provider.name,
                    named_host(&m.to)
                ),
            ));
        }
        if commit(state, &plan, upload, by).await? {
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

pub fn unanswered(said: &Said) -> CoreError {
    CoreError::ConflictCode(
        "plugin_refuses",
        format!(
            "the plugin didn't answer about the settings of {:?}, so nothing has changed: {}",
            said.provider.name, said.reason
        ),
    )
}

/// Stores the plan and changes the registry; `false`, with nothing changed, if the configuration did since.
async fn commit(state: &SharedState, plan: &Plan, upload: &Upload, by: &By) -> CoreResult<bool> {
    let now = state.clock.now();
    let (revision, plugin, edited) = (plan.revision, plan.plugin.clone(), plan.edited.clone());
    let kept = plan.kept_secrets.clone();
    let (upload, by, alerts) = (upload.clone(), by.clone(), state.alerts.clone());
    let old = state.config.modules.as_of_now();
    let registry = state.config.modules.downloads.clone();
    let (after_commit, noted) = (plan.plugin.clone(), alerts.clone());
    let done = state
        .config
        .change_settings(
            move |tx| {
                let module = &upload.described.module.id;
                if crate::config::store::revision(tx)? != revision
                    || built_in::kept_secrets(tx, module).map_err(CoreError::Other)? != kept
                {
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
                let d = &upload.described;
                let (version, module) = (&d.version, &d.module.id);
                let had: Option<(String, String, bool)> = tx
                    .query_row(
                        "SELECT version, identity, off FROM plugins WHERE module = ?1 AND kind = 'download'",
                        [module],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()?;
                let names_it = had
                    .as_ref()
                    .is_some_and(|(_, identity, _)| *identity == upload.identity);
                let off = had.as_ref().is_some_and(|(_, _, off)| *off);
                let has_place = old.downloads.plugin(module).is_some();
                let expected = match &by {
                    By::Upload(_) => true,
                    By::On(_) => names_it && off,
                    By::Back => names_it && !off && !has_place,
                };
                if !expected {
                    // Somebody installed another build, removed this one, or switched it.
                    return Err(CoreError::NotFound(format!("the plugin {module:?} has changed")));
                }
                let installed = had.as_ref().map(|(version, ..)| version.as_str());
                let same = names_it && has_place;
                let compared = compared(version, installed, &old.downloads, module);
                let mut changes = Changes::default();
                let stays_off = off && matches!(by, By::Upload(_));
                let actor = write_change(tx, now, by, &upload, stays_off)?;
                // While the built-in module runs, the providers have nothing of a plugin that is off. Else they
                // wait for this build from now on, with the settings that it gives them.
                let follows = !stays_off || has_place;
                if follows {
                    store(tx, now, &actor, &before, &mut after, &plugin, edited).map_err(CoreError::Other)?;
                }
                if !stays_off {
                    built_in::decided(tx, &alerts, module, &mut changes).map_err(CoreError::Other)?;
                }
                if follows && !same && compared.is_some_and(|c| c != Some(Ordering::Greater)) {
                    // What ran before may have remembered what this one can't read.
                    for p in after.feed_providers.values().filter(|p| p.module == *module) {
                        crate::config::change::check_in_full(tx, &after, &p.id).map_err(CoreError::Other)?;
                    }
                }
                let waits = (stays_off && has_place)
                    .then(|| super::off::reason(tx, after, module, now))
                    .transpose()?;
                crate::config::change::bump_revision(tx)?;
                Ok(Some((changes, stays_off, waits)))
            },
            move |done| {
                let Some((changes, stays_off, waits)) = done else {
                    return Ok(());
                };
                let set = match waits {
                    Some(why) => registry.set_plugin(Arc::new(after_commit.without_program(why.clone()))),
                    None if *stays_off => Ok(()), // The built-in module goes on running.
                    None => registry.set_plugin(after_commit),
                };
                noted.committed(changes);
                set.map_err(CoreError::Invalid)
            },
        )
        .await?;
    let Some((changes, ..)) = done else {
        return Ok(false);
    };
    state.alerts.announce(changes);
    Ok(true)
}

/// The plugin's row as `by` has it, and its journal entry. Returns who the changes that follow are from.
fn write_change(
    tx: &Transaction<'_>,
    now: jiff::Timestamp,
    by: By,
    upload: &Upload,
    stays_off: bool,
) -> CoreResult<Actor> {
    let (version, module) = (&upload.described.version, &upload.described.module.id);
    match by {
        By::Upload(actor) => {
            let replaced = write_row(tx, upload, now)?;
            let diff = json!({
                "op": if replaced.is_some() { "update" } else { "create" },
                "version": version, "replaces": replaced, "file": upload.file_name,
                "blake3": upload.identity, "off": stays_off,
            });
            journal(tx, now, &actor, "plugin", module, diff)?;
            Ok(actor)
        }
        By::On(actor) => {
            super::off::write_on(tx, now, &actor, module, version)?;
            Ok(actor)
        }
        By::Back => Ok(Actor::system()),
    }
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

/// The build's answers, and the providers that change with it.
fn store(
    tx: &Transaction<'_>,
    now: jiff::Timestamp,
    actor: &Actor,
    before: &Model,
    after: &mut Model,
    plugin: &Plugin,
    edited: Vec<FeedProviderDef>,
) -> anyhow::Result<()> {
    for p in before.feed_providers.values().filter(|p| p.module == plugin.id()) {
        let (identity, answer) = crate::modules::plugins::row_of(&after.modules, p)?;
        tx.execute(
            "UPDATE feed_providers SET plugin_identity = ?2, plugin_answer_json = ?3 WHERE id = ?1",
            params![p.id, identity, answer],
        )?;
    }
    for p in edited {
        let id = p.id.clone();
        after.feed_providers.insert(id.clone(), p);
        crate::config::change::persist_feed_provider(tx, now, before, after, &id)?;
        crate::config::change::journal_diff(tx, now, actor, before, after, EntityKind::FeedProvider, &id)?;
    }
    Ok(())
}

pub fn journal(
    tx: &Transaction<'_>,
    now: jiff::Timestamp,
    actor: &Actor,
    entity: &str,
    id: &str,
    mut diff: Value,
) -> rusqlite::Result<()> {
    if let Some(d) = diff.as_object_mut() {
        d.insert("source".into(), Value::String(actor.source.clone()));
    }
    tx.execute(
        "INSERT INTO config_changes(at, source_ip, entity, entity_id, diff_json) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![crate::util::ts(&now), actor.ip, entity, id, diff.to_string()],
    )?;
    Ok(())
}

/// What a start leaves for later, as the plugins have to be asked for it.
pub async fn after_start(state: SharedState) {
    take_back(&state).await;
    follow_presets(&state).await;
}

/// Plugins that a built-in module stands in for get their place back, once they have said what they make of
/// its providers.
async fn take_back(state: &SharedState) {
    let downloads = &state.config.modules.downloads;
    let rows = state.db.read(crate::modules::plugins::rows).await;
    let rows = rows.unwrap_or_else(|e| {
        tracing::warn!(error = %format!("{e:#}"), "cannot read which plugins wait for their place");
        vec![]
    });
    for row in rows {
        let aside = row.kind == Kind::Download
            && downloads.has_built_in(&row.module)
            && downloads.plugin(&row.module).is_none()
            && !row.off;
        let (true, Some(module)) = (aside && built_in::goes_first(&row), row.description.clone()) else {
            continue;
        };
        let (programs, identity, protocol) =
            (state.plugins.programs.clone(), row.identity.clone(), row.protocol);
        let id = row.module.clone();
        // Still not to be read, or removed by now: nothing is new.
        let Ok(Ok(program)) =
            tokio::task::spawn_blocking(move || programs.find(&id, &identity, protocol)).await
        else {
            continue;
        };
        let upload = Upload {
            identity: row.identity.clone(),
            described: Described {
                module,
                version: row.version.clone(),
            },
            file_name: row.file_name.clone(),
            size: row.size,
            told: Told::new(),
        };
        // Without the lock on changes, as a plugin can take its time: the commit looks whether the row still
        // names this build.
        let why = match install(state, &upload, program, &By::Back).await {
            Ok(_) => {
                tracing::info!(module = row.module, "a plugin has its place back");
                continue;
            }
            Err(CoreError::NotFound(_)) => continue,
            Err(why) => why,
        };
        tracing::warn!(module = row.module, error = %why, "a plugin doesn't get its place back");
        let alerts = state.alerts.clone();
        let downloads = downloads.clone();
        let told = state.db.write(move |c| {
            let tx = c.transaction()?;
            let none_runs = downloads.plugin(&row.module).is_none();
            let mut changes = Changes::default();
            if names_it(&tx, &row.module, &row.identity)? && none_runs {
                built_in::tell(&tx, &alerts, &row, "meanwhile", &why.to_string(), &mut changes)?;
            }
            tx.commit()?;
            alerts.committed(&changes);
            alerts.announce(changes);
            Ok::<_, anyhow::Error>(())
        });
        if let Err(e) = told.await {
            tracing::warn!(error = %format!("{e:#}"), "cannot store why a plugin doesn't get its place back");
        }
    }
}

/// This release may have other presets than the one before it. Where a built-in module runs, the start
/// brings its providers in line. A plugin in the place of one has to be asked first.
async fn follow_presets(state: &SharedState) {
    let downloads = &state.config.modules.downloads;
    for id in downloads
        .ids()
        .into_iter()
        .filter(|id| downloads.has_built_in(id))
    {
        let mut done = Ok(false);
        for _ in 0..PLANS {
            // Again each time: somebody can have installed another build, or gone back.
            let Some(plugin) = downloads.plugin(&id).filter(|p| p.waiting().is_none()) else {
                done = Ok(true);
                break;
            };
            done = follow(state, &plugin).await;
            if !matches!(done, Ok(false)) {
                break;
            }
        }
        let error = match done {
            Ok(true) => continue,
            Ok(false) => "the configuration kept changing".to_owned(),
            Err(e) => e.to_string(),
        };
        tracing::warn!(
            module = id,
            error,
            "cannot bring a plugin's providers in line with this release's presets"
        );
    }
}

/// `false`, with nothing changed, if the configuration did meanwhile.
async fn follow(state: &SharedState, plugin: &Arc<Plugin>) -> CoreResult<bool> {
    let (model, revision) = state.config.model_at_revision().await?;
    let mut after = model.clone();
    let mut edited = Vec::new();
    let had = broken(&model, &model, plugin.id(), state.clock.now());
    let id = plugin.id().to_owned();
    let kept = state.db.read(move |c| built_in::kept_secrets(c, &id));
    let mut kept = kept.await.map_err(CoreError::Other)?;
    let kept_before = kept.clone();
    for p in model.feed_providers.values().filter(|p| p.module == plugin.id()) {
        let Ok(next) = feed_live::resolve_provider_definition(&model.modules, p) else {
            continue;
        };
        if next.config == p.config {
            continue;
        }
        let (wanted, from) = (next.config.clone(), feed_live::destination(&model.modules, p));
        // Why, and whether that is a refusal of these settings.
        let refused = match answer(plugin, &wanted).await {
            Err(why) => Some((why.to_string(), matches!(why, Declined::Refused(_)))),
            Ok(said) if said.config == p.config => continue,
            Ok(said) => {
                let to = feed_live::host_of(said.location);
                let kept = kept.remove(&p.id).unwrap_or_default();
                let move_ = moved(&Named::of(p), &from, to, &said.config, kept);
                let next = FeedProviderDef {
                    config: said.config,
                    ..next
                };
                if untold(move_.as_slice(), &Told::new()).is_some() {
                    // A save keeps its source by itself ([`feed_live::kept_source`]).
                    Some((feed_live::MOVED_CREDENTIALS.to_owned(), false))
                } else {
                    edited.push(FeedProviderDef {
                        config: next.config.clone(),
                        ..p.clone()
                    });
                    after.feed_providers.insert(p.id.clone(), next);
                    let mut why = broken(&model, &after, plugin.id(), state.clock.now());
                    if !why.is_empty() {
                        after.feed_providers.insert(p.id.clone(), p.clone());
                        edited.pop();
                    }
                    // What was wrong before is no refusal of these settings.
                    let new = why.iter().any(|w| w.provider.id == p.id && !had.contains(w));
                    why.pop().map(|w| (w.reason, new))
                }
            }
        };
        let Some((reason, refuses)) = refused else {
            continue;
        };
        tracing::warn!(provider = %p.id, reason, "a feed provider keeps its last definition");
        if refuses {
            match with_its_own(plugin, &model.modules, p, &wanted, &from).await {
                Ok(own) => edited.extend(own.filter(|own| own.stored != p.stored)),
                Err(why) => tracing::warn!(provider = %p.id, why, "its plugin didn't answer"),
            }
        }
    }
    if edited.is_empty() {
        return Ok(true);
    }
    let (now, plugin) = (state.clock.now(), plugin.clone());
    let registry = state.config.modules.downloads.clone();
    let change = move |tx: &Transaction<'_>| {
        // Another build may have taken its place before the configuration was read: what this one said is of no use.
        let runs = registry.plugin(plugin.id());
        let current = runs.is_some_and(|now| now.identity() == plugin.identity())
            && crate::config::store::revision(tx)? == revision
            && built_in::kept_secrets(tx, plugin.id()).map_err(CoreError::Other)? == kept_before;
        if current {
            let mut after = model.clone();
            store(tx, now, &Actor::system(), &model, &mut after, &plugin, edited)
                .map_err(CoreError::Other)?;
            crate::config::change::bump_revision(tx)?;
        }
        Ok(current)
    };
    let stored = state.config.change_settings(change, |_| Ok(())).await?;
    if stored {
        state.feeds.reload(state).await;
    }
    Ok(stored)
}

/// Removes the program of `module`. If the module is built in too, that one takes over
/// ([`super::go_back`]), and `told` says of which moves of secrets the person knows. Else its providers wait
/// from now on: `expected` are those that the person was told of, and any other one stops the removal.
pub async fn remove(
    state: &SharedState,
    module: &str,
    expected: &[String],
    told: &Told,
    actor: &Actor,
) -> CoreResult<Vec<Named>> {
    if state.config.modules.downloads.has_built_in(module) {
        super::go_back::go_back(state, module, told, actor).await?;
        return Ok(vec![]);
    }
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
                remove_row(tx, now, &actor, &id, &providers, &expected)?;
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

/// Refuses a change that makes a provider wait that the person wasn't told of.
pub(super) fn all_told(mut providers: impl Iterator<Item = Named>, expected: &[String]) -> CoreResult<()> {
    match providers.find(|p| !expected.contains(&p.id)) {
        None => Ok(()),
        Some(p) => Err(CoreError::ConflictCode(
            "in_use",
            format!("the provider {:?} uses the plugin too: look at it again", p.name),
        )),
    }
}

/// Takes the program from the row of `module`, which `providers` use; the row stays while there are any.
pub(super) fn remove_row(
    tx: &Transaction<'_>,
    now: jiff::Timestamp,
    actor: &Actor,
    module: &str,
    providers: &[Named],
    expected: &[String],
) -> CoreResult<()> {
    all_told(providers.iter().cloned(), expected)?;
    let version: Option<String> = tx
        .query_row(
            "SELECT version FROM plugins WHERE module = ?1 AND NOT removed",
            [module],
            |r| r.get(0),
        )
        .optional()?;
    let version = version.ok_or_else(|| CoreError::NotFound(format!("no plugin {module:?}")))?;
    if providers.is_empty() {
        tx.execute("DELETE FROM plugins WHERE module = ?1", [module])?;
    } else {
        tx.execute(
            "UPDATE plugins SET removed = 1, off = 0 WHERE module = ?1",
            [module],
        )?;
    }
    journal(
        tx,
        now,
        actor,
        "plugin",
        module,
        json!({"op": "delete", "version": version}),
    )?;
    crate::config::change::bump_revision(tx)?;
    Ok(())
}

/// Forgets the removed plugins that no provider names any more.
pub async fn forget_removed(state: &SharedState) -> CoreResult<()> {
    const UNUSED: &str = "removed AND module NOT IN
        (SELECT module FROM feed_providers UNION ALL SELECT module FROM lookup_providers)";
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
    let modules = state.config.modules.clone();
    let forget = |tx: &Transaction<'_>| {
        let mut st = tx.prepare(&format!("DELETE FROM plugins WHERE {UNUSED} RETURNING module"))?;
        let gone = st.query_map([], |r| r.get(0))?;
        Ok(gone.collect::<rusqlite::Result<Vec<String>>>()?)
    };
    let gone = state.config.change_settings(forget, move |gone| {
        for module in gone {
            modules.downloads.remove_plugin(module);
            modules.lookups.remove_plugin(module);
        }
        Ok(())
    });
    gone.await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a provider runs with becomes its own, member by member, and nothing else does.
    #[test]
    fn a_provider_keeps_its_own_members() {
        let forms = |config: Value, stored: Value, next: Value| {
            its_own(&config, json!({"config": stored}), &next)
                .map(|form| form["config"].clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            forms(
                json!({"options": {"strict": true}, "part": "old", "same": 1}),
                json!({"options": {"strict": true}}),
                json!({"options": {"strict": true, "mode": "new"}, "part": "new", "same": 1}),
            ),
            [
                json!({"options": {"strict": true, "mode": null}, "part": "old"}),
                json!({"options": {"strict": true}, "part": "old"}),
            ]
        );
        assert_eq!(
            forms(json!({}), json!({}), json!({"a": 1, "b": 2})),
            [
                json!({"a": null, "b": null}),
                json!({"b": null}),
                json!({"a": null}),
                json!({})
            ]
        );
        // The object is missing as a whole.
        assert_eq!(
            forms(json!({}), json!({}), json!({"a": {"b": {"c": 1}}, "d": 2})),
            [
                json!({"a": {"b": {"c": null}}, "d": null}),
                json!({"d": null}),
                json!({"a": {"b": {"c": null}}}),
                json!({"a": null, "d": null}),
                json!({"d": null}),
                json!({"a": null}),
                json!({})
            ]
        );
        assert_eq!(
            forms(json!({"a": 1}), json!({}), json!({"a": {"b": 2}})),
            [json!({"a": 1})]
        );
    }

    /// Takes no null, and reads from another host with the new `region`.
    struct Moves;

    #[async_trait::async_trait]
    impl Runner for Moves {
        async fn describe(&self, c: &Value) -> Result<ConfigDescription, Declined> {
            if c.as_object().is_some_and(|c| c.values().any(Value::is_null)) {
                return Err(Declined::Refused("no null".into()));
            }
            let host = if c["region"] == "new" { "other" } else { "lists" };
            Ok(serde_json::from_value(json!({
                "config": c, "location": format!("https://{host}.example/"), "epoch_key": "k", "pause_scope": "p",
                "can_list": false, "default_files": []
            }))
            .unwrap())
        }
        async fn check(
            &self,
            _: &picket_download::Ctx,
            _: &Value,
            _: Option<&Value>,
            _: &[picket_download::FileCheck],
            _: &[String],
        ) -> Result<picket_download::ProviderCheck, picket_download::CheckError> {
            Err(picket_download::CheckError::Missing)
        }
        async fn history(
            &self,
            _: &picket_download::Ctx,
            _: &Value,
            _: &str,
        ) -> anyhow::Result<Vec<picket_download::ChangeTime>> {
            Ok(vec![])
        }
        async fn maintain(&self, _: &picket_download::Ctx, _: &Value, _: &str) -> anyhow::Result<()> {
            Ok(())
        }
    }

    /// The only form that the build takes reads from another host: it isn't stored.
    #[tokio::test]
    async fn no_form_that_moves_a_provider_is_stored() {
        for (region, stays) in [("new", false), ("old", true)] {
            let module = serde_json::from_value(json!({
                "id": "moves", "config_schema": {"type": "object", "properties": {
                    "part": {"default": "new"}, "region": {"default": region}}},
                "receives_sqs_messages": false, "lists_files": false, "fixed_file": null, "default_files": [],
                "formats": ["plain"], "default_feed": {"format": "plain"}, "max_concurrent": 1,
                "keeps_slot_while_downloading": false
            }))
            .unwrap();
            let plugin = Arc::new(Plugin::new("x".into(), module, [], Ok(Arc::new(Moves))));
            let modules = Catalogues::default().as_of_now();
            modules.downloads.set_plugin(plugin.clone()).unwrap();
            let p = FeedProviderDef {
                id: "p".into(),
                module: "moves".into(),
                config: json!({"part": "old"}),
                stored: Some(json!({})),
                ..Default::default()
            };
            let next = json!({"part": "new", "region": region});
            let kept = with_its_own(&plugin, &modules, &p, &next, "lists.example")
                .await
                .unwrap();
            let own = kept.map(|p| p.stored.unwrap()["config"].clone());
            assert_eq!(own, stays.then(|| json!({"part": "old"})), "{region}");
        }
    }

    #[test]
    fn a_move_names_every_secret_and_a_host_that_isnt_known() {
        let provider = Named {
            id: "list".into(),
            name: "The list".into(),
        };
        let move_of = |from: &str, to: &str, config: Value, kept: &[&str]| {
            let kept = kept.iter().map(|k| (*k).to_owned()).collect();
            moved(&provider, from, feed_live::host_of(to.to_owned()), &config, kept)
                .map(|m| (m.from, m.to, m.secrets))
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
