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
#[cfg(any(test, feature = "testkit"))]
pub mod testkit;

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::Value;

pub use picket_provider_sdk::download::*;

/// The download modules by id.
#[derive(Clone)]
pub struct Registry {
    modules: BTreeMap<&'static str, Arc<dyn DownloadModule>>,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.modules.keys()).finish()
    }
}

impl Registry {
    pub fn empty() -> Self {
        Self {
            modules: BTreeMap::new(),
        }
    }

    pub fn register(&mut self, module: Arc<dyn DownloadModule>) -> Result<(), String> {
        let id = module.id();
        picket_provider_sdk::check_module_id(id)?;
        if self.modules.contains_key(id) {
            return Err(format!("duplicate download module {id:?}"));
        }
        self.modules.insert(id, module);
        Ok(())
    }

    pub fn normalize(&self, id: &str, cfg: &Value) -> Result<Normalized, String> {
        self.get(id)
            .ok_or_else(|| {
                format!(
                    "{id:?} is not a download module ({})",
                    self.ids().collect::<Vec<_>>().join(", ")
                )
            })?
            .normalize_config(cfg)
    }

    pub fn pause_scope(&self, id: &str, cfg: &Value) -> String {
        self.get(id).map_or_else(|| id.to_owned(), |m| m.pause_scope(cfg))
    }

    pub fn receives_sqs_messages(&self, id: &str) -> bool {
        self.get(id).is_some_and(|m| m.receives_sqs_messages())
    }

    pub fn get(&self, id: &str) -> Option<Arc<dyn DownloadModule>> {
        self.modules.get(id).cloned()
    }

    /// Module ids, sorted.
    pub fn ids(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.modules.keys().copied()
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
        assert_eq!(r.ids().collect::<Vec<_>>(), ["third_party_2"]);
    }
}
