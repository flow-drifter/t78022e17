//! The module registry (providers.md §1). [`Registry`] holds each linked module's constructor and
//! save-time config check by id, and builds a module only when something asks for it (#44). Core
//! and the edge register their built-in modules from explicit lists, and a build adds its own, with
//! [`Registry::register_module`].
//!
//! **Sharing and release.** Every lookup provider of a module shares one instance: the registry
//! keeps a [`Weak`] to it and hands out that instance while any holder (a provider's settings, a
//! call still running) keeps it alive. Once the last one lets go the module is dropped, and the
//! next request builds a new one. What the registry itself keeps is bookkeeping: the id, the
//! constructor, and the weak pointer, which holds the module struct's own allocation (not what
//! the module owns on the heap) until the slot is used again. A module added with
//! the test-only `insert` is held for the registry's lifetime, as before.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, Weak};

use crate::secrets;
use crate::{LookupModule, Preset};

use picket_provider_sdk::check_module_id;
use std::sync::PoisonError;

/// Why a stored config doesn't fit its module. The message names the field or rule at fault;
/// secret values are replaced by placeholders before checking, so none can appear in it.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("unknown lookup module {0:?}")]
    UnknownModule(String),
    #[error("{0}")]
    Secret(#[from] secrets::SecretError),
    #[error("invalid config: {0}")]
    Invalid(String),
}

/// Builds a module.
pub type ModuleFactory = Arc<dyn Fn() -> Arc<dyn LookupModule> + Send + Sync>;

enum Source {
    /// Built on demand and shared while in use.
    Make(ModuleFactory),
    /// Held for the registry's lifetime.
    #[cfg(any(test, feature = "testkit"))]
    Fixed(Arc<dyn LookupModule>),
}

type ConfigValidator = fn(&serde_json::Value) -> Result<(), String>;

struct Slot {
    validate: ConfigValidator,
    source: Source,
    live: Mutex<Option<Weak<dyn LookupModule>>>,
}

impl Slot {
    fn get(&self) -> Arc<dyn LookupModule> {
        match &self.source {
            #[cfg(any(test, feature = "testkit"))]
            Source::Fixed(m) => Arc::clone(m),
            Source::Make(make) => {
                let mut live = self.live.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(m) = live.as_ref().and_then(Weak::upgrade) {
                    return m;
                }
                let m = make();
                *live = Some(Arc::downgrade(&m));
                m
            }
        }
    }

    fn is_live(&self) -> bool {
        match &self.source {
            #[cfg(any(test, feature = "testkit"))]
            Source::Fixed(_) => true,
            Source::Make(_) => self
                .live
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_ref()
                .is_some_and(|w| w.strong_count() > 0),
        }
    }
}

/// Lookup modules by id. Clones share their slots, and so their live instances.
#[derive(Clone)]
pub struct Registry {
    modules: BTreeMap<&'static str, Arc<Slot>>,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.modules.keys()).finish()
    }
}

impl Registry {
    /// An empty registry (tests add their own modules).
    pub fn empty() -> Self {
        Self {
            modules: BTreeMap::new(),
        }
    }

    /// Adds or replaces a module held for the registry's lifetime (tests, or a side that wraps
    /// a module).
    #[cfg(any(test, feature = "testkit"))]
    pub fn insert(&mut self, module: Arc<dyn LookupModule>) {
        let id = module.id();
        self.put(id, Source::Fixed(module), Self::any_config());
    }

    /// Adds or replaces a module built by `make` when first asked for and shared while in use
    /// (tests with an instrumented module). `make` must build a module whose `id()` is `id`.
    #[cfg(any(test, feature = "testkit"))]
    pub fn insert_factory(&mut self, id: &'static str, make: ModuleFactory) {
        self.put(id, Source::Make(make), Self::any_config());
    }

    /// The validator of a module added for a test: only its secret references are checked.
    #[cfg(any(test, feature = "testkit"))]
    fn any_config() -> ConfigValidator {
        |_| Ok(())
    }

    /// Registers `M` under its own id. It is built with `M::default()` when first needed, and stored
    /// configs are checked by its `validate`. Both here and for a check, an instance is made and dropped.
    pub fn register_module<M: LookupModule + Default + 'static>(&mut self) -> Result<(), String> {
        let id = M::default().id();
        check_module_id(id)?;
        if self.contains(id) {
            return Err(format!("duplicate lookup module {id:?}"));
        }
        self.put(id, Source::Make(Arc::new(|| Arc::new(M::default()))), |cfg| {
            M::default().validate(cfg)
        });
        Ok(())
    }

    fn put(&mut self, id: &'static str, source: Source, validate: ConfigValidator) {
        self.modules.insert(
            id,
            Arc::new(Slot {
                validate,
                source,
                live: Mutex::new(None),
            }),
        );
    }

    /// The module, built if no one holds it now.
    pub fn get(&self, id: &str) -> Option<Arc<dyn LookupModule>> {
        self.modules.get(id).map(|s| s.get())
    }

    /// Whether `id` is a known module (builds nothing).
    pub fn contains(&self, id: &str) -> bool {
        self.modules.contains_key(id)
    }

    /// Whether an instance of `id` exists now (always for one added with the test-only `insert`).
    pub fn is_live(&self, id: &str) -> bool {
        self.modules.get(id).is_some_and(|s| s.is_live())
    }

    /// Module ids, sorted.
    pub fn ids(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.modules.keys().copied()
    }

    /// The module's presets (empty for an unknown module).
    pub fn presets(&self, id: &str) -> Vec<Preset> {
        self.get(id).map(|m| m.presets()).unwrap_or_default()
    }

    /// Checks a stored config (with `${secret:name}` references) against its module's `Config`,
    /// for core's save path: references must be well formed, and the config must pass the
    /// module's validator with placeholder values in their place. A module added with the
    /// test-only `insert` is only checked for its references.
    pub fn validate_config(&self, id: &str, cfg: &serde_json::Value) -> Result<(), ConfigError> {
        let slot = self
            .modules
            .get(id)
            .ok_or_else(|| ConfigError::UnknownModule(id.to_owned()))?;
        (slot.validate)(&secrets::with_placeholders(cfg)?).map_err(ConfigError::Invalid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{CountedModule, ModuleCounters};

    macro_rules! module {
        ($name:ident, $id:literal) => {
            #[derive(Default)]
            struct $name;
            #[async_trait::async_trait]
            impl LookupModule for $name {
                fn id(&self) -> &'static str {
                    $id
                }
                fn config_schema(&self) -> schemars::Schema {
                    schemars::json_schema!({})
                }
                fn validate(&self, cfg: &serde_json::Value) -> Result<(), String> {
                    match cfg["key"].as_str() {
                        Some(key) if !key.contains("${secret:") => Ok(()),
                        Some(_) => Err("a reference reached the module".into()),
                        None => Err("key is required".into()),
                    }
                }
                async fn lookup(
                    &self,
                    _: &crate::LookupCtx,
                    _: &serde_json::Value,
                    _: &str,
                ) -> Result<crate::Answer, crate::LookupError> {
                    unreachable!()
                }
            }
        };
    }
    module!(ThirdParty, "third_party_2");
    module!(Empty, "");
    module!(Upper, "Upper");
    module!(Dash, "with-dash");
    module!(Dot, "dot.ted");
    module!(Space, "sp ace");
    module!(Umlaut, "ü");

    #[test]
    fn a_module_is_registered_under_its_own_checked_id() {
        let mut r = Registry::empty();
        for refused in [
            r.register_module::<Empty>(),
            r.register_module::<Upper>(),
            r.register_module::<Dash>(),
            r.register_module::<Dot>(),
            r.register_module::<Space>(),
            r.register_module::<Umlaut>(),
        ] {
            assert!(refused.is_err());
        }
        r.register_module::<ThirdParty>().unwrap();
        assert!(r.register_module::<ThirdParty>().is_err(), "a duplicate id");
        assert_eq!(r.ids().collect::<Vec<_>>(), ["third_party_2"]);
        assert!(!r.is_live("third_party_2"), "built when first needed");
        let (one, two) = (r.get("third_party_2").unwrap(), r.get("third_party_2").unwrap());
        assert!(Arc::ptr_eq(&one, &two), "shared while in use");
        drop((one, two));
        assert!(!r.is_live("third_party_2"));
    }

    /// A config is checked with placeholders for its secrets, by the module's own `validate`.
    #[test]
    fn validate_with_secret_refs() {
        let mut r = Registry::empty();
        r.register_module::<ThirdParty>().unwrap();
        let check = |cfg| r.validate_config("third_party_2", &cfg);
        check(serde_json::json!({"key": "${secret:k}"})).unwrap();
        assert!(!r.is_live("third_party_2"), "a check keeps no instance");
        assert!(matches!(
            check(serde_json::json!({"key": "${secret:}"})),
            Err(ConfigError::Secret(_))
        ));
        assert_eq!(
            check(serde_json::json!({"other": 1})),
            Err(ConfigError::Invalid("key is required".into()))
        );
        assert!(matches!(
            r.validate_config("nope", &serde_json::json!({})),
            Err(ConfigError::UnknownModule(_))
        ));
    }

    /// #44: a module is built when first asked for, shared while held, dropped after its last
    /// holder, and built again on the next request.
    #[test]
    fn modules_are_built_on_demand_shared_and_released() {
        let counters = Arc::new(ModuleCounters::default());
        let mut r = Registry::empty();
        r.insert_factory("counted", CountedModule::factory(1 << 20, Arc::clone(&counters)));
        assert!(r.contains("counted") && !r.is_live("counted"));
        assert_eq!(counters.get(), (0, 0));
        let one = r.get("counted").unwrap();
        let two = r.clone().get("counted").unwrap();
        assert!(
            Arc::ptr_eq(&one, &two),
            "one instance per module, also through a clone"
        );
        assert_eq!(counters.get(), (1, 0));
        drop(one);
        assert_eq!(counters.get(), (1, 0), "still held");
        drop(two);
        assert_eq!(counters.get(), (1, 1));
        assert!(!r.is_live("counted"), "released after its last holder");
        let again = r.get("counted").unwrap();
        assert_eq!(counters.get(), (2, 1), "built again after release");
        drop(again);
        assert_eq!(counters.get(), (2, 2));
    }
}
