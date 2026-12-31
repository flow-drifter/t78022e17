//! The host side of download modules: the HTTP transport a check's [`Ctx`] uses ([`client`]:
//! reqwest over rustls, proxies, core's resolver, route checks) and the [`Registry`] of the
//! modules a build links. The module contract is `picket_provider_sdk::download`'s, re-exported
//! here; the built-in modules are crates of their own under `providers/download/`.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "test code may use convenience path/clock checks and discard setup results"
    )
)]

pub mod client;
pub mod plugin;
pub mod process;
#[cfg(any(test, feature = "testkit"))]
pub mod testkit;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, PoisonError, RwLock};

use serde_json::Value;

pub use picket_provider_sdk::download::*;
pub use plugin::{Plugin, Runner};

/// The download modules by id: those this build links and the plugins, which may change while the
/// host runs. All of the host shares one. A module taken from it stays usable, so a check ends with
/// the module it began with.
pub struct Registry {
    built_in: BTreeMap<String, Arc<dyn DownloadModule>>,
    plugins: RwLock<BTreeMap<String, Arc<Plugin>>>,
}

/// A registry of its own with the same modules.
impl Clone for Registry {
    fn clone(&self) -> Self {
        Self {
            built_in: self.built_in.clone(),
            plugins: RwLock::new(self.plugins().clone()),
        }
    }
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.ids()).finish()
    }
}

impl Registry {
    pub fn empty() -> Self {
        Self {
            built_in: BTreeMap::new(),
            plugins: RwLock::default(),
        }
    }

    pub fn register(&mut self, module: Arc<dyn DownloadModule>) -> Result<(), String> {
        let id = module.id().to_owned();
        picket_provider_sdk::check_module_id(&id)?;
        if self.get(&id).is_some() {
            return Err(format!("duplicate download module {id:?}"));
        }
        self.built_in.insert(id, module);
        Ok(())
    }

    fn plugins(&self) -> std::sync::RwLockReadGuard<'_, BTreeMap<String, Arc<Plugin>>> {
        self.plugins.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Puts `plugin` in the place of the one with its id, or of the built-in module.
    pub fn set_plugin(&self, plugin: Arc<Plugin>) -> Result<(), String> {
        let id = plugin.id().to_owned();
        picket_provider_sdk::check_module_id(&id)?;
        let mut plugins = self.plugins.write().unwrap_or_else(PoisonError::into_inner);
        plugins.insert(id, plugin);
        Ok(())
    }

    /// If the module is built in too, that one runs from now on.
    pub fn remove_plugin(&self, id: &str) {
        let mut plugins = self.plugins.write().unwrap_or_else(PoisonError::into_inner);
        plugins.remove(id);
    }

    /// Whether the module `id` is built in, also while a plugin is in its place.
    pub fn has_built_in(&self, id: &str) -> bool {
        self.built_in.contains_key(id)
    }

    /// The built-in module `id`, also while a plugin is in its place.
    pub fn built_in(&self, id: &str) -> Option<&dyn DownloadModule> {
        self.built_in.get(id).map(AsRef::as_ref)
    }

    /// The plugin that is the module `id`; `None` if the built-in one runs.
    pub fn plugin(&self, id: &str) -> Option<Arc<Plugin>> {
        self.plugins().get(id).cloned()
    }

    /// Has the plugins answer `questions` ([`plugin::unasked`]).
    pub async fn ask(&self, questions: &[plugin::Question]) {
        for q in questions {
            if let Some(p) = self.plugin(&q.module) {
                p.describe(&q.config).await;
            }
        }
    }

    /// Why the module `id` can't run now: it is a plugin that isn't there or doesn't work.
    pub fn waiting(&self, id: &str) -> Option<String> {
        self.plugin(id)?.waiting().map(str::to_owned)
    }

    /// The module `id` for a call that runs it, or why it can't run now ([`Self::waiting`]).
    pub fn runnable(&self, id: &str) -> Option<Result<Arc<dyn DownloadModule>, String>> {
        if let Some(plugin) = self.plugin(id) {
            return Some(match plugin.waiting() {
                Some(why) => Err(why.to_owned()),
                None => Ok(plugin),
            });
        }
        self.get(id).map(Ok)
    }

    pub fn normalize(&self, id: &str, cfg: &Value) -> Result<Normalized, String> {
        self.get(id)
            .ok_or_else(|| format!("{id:?} is not a download module ({})", self.ids().join(", ")))?
            .normalize_config(cfg)
    }

    pub fn pause_scope(&self, id: &str, cfg: &Value) -> String {
        self.get(id).map_or_else(|| id.to_owned(), |m| m.pause_scope(cfg))
    }

    pub fn receives_sqs_messages(&self, id: &str) -> bool {
        self.get(id).is_some_and(|m| m.receives_sqs_messages())
    }

    pub fn get(&self, id: &str) -> Option<Arc<dyn DownloadModule>> {
        match self.plugin(id) {
            Some(p) => Some(p),
            None => self.built_in.get(id).cloned(),
        }
    }

    /// Module ids, sorted.
    pub fn ids(&self) -> Vec<String> {
        let plugins = self.plugins();
        let ids: BTreeSet<&String> = self.built_in.keys().chain(plugins.keys()).collect();
        ids.into_iter().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Named(&'static str);

    #[async_trait::async_trait]
    impl DownloadModule for Named {
        fn id(&self) -> &'static str {
            self.0
        }
        fn config_schema(&self) -> schemars::Schema {
            schemars::json_schema!({"type": "object"})
        }
        fn location(&self, _cfg: &Value) -> String {
            String::new()
        }
        async fn check(
            &self,
            _ctx: &Ctx,
            _cfg: &Value,
            _state: Option<&Value>,
            _feeds: &[FileCheck],
            _select: &[String],
        ) -> Result<ProviderCheck, CheckError> {
            Err(CheckError::Missing)
        }
        fn normalize_config(&self, cfg: &Value) -> Result<Normalized, String> {
            Ok(Normalized {
                config: cfg.clone(),
                notice: None,
            })
        }
    }

    /// A linked module's id goes into lane keys, pause scopes and API paths.
    #[test]
    fn registration_checks_the_module_id() {
        let mut r = Registry::empty();
        for bad in ["", "Example", "third-party", "a/b", "feed:x"] {
            assert!(r.register(Arc::new(Named(bad))).is_err(), "{bad:?}");
        }
        assert!(r.register(Arc::new(Named("third_party_2"))).is_ok());
        assert!(r.register(Arc::new(Named("third_party_2"))).is_err());
        assert_eq!(r.ids(), ["third_party_2"]);
    }
}
