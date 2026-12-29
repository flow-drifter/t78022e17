//! Test doubles for the runtime's users (feature `testkit`): a scripted module whose behaviour a
//! closure decides, and a counted one. The mock clients and the manual clock are
//! `picket_provider_sdk::testkit`'s.

use serde_json::Value;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::{Answer, LookupError, LookupModule, SelfTest};
use std::sync::PoisonError;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The future a [`ScriptedModule`]'s closure returns.
pub type ScriptFuture = Pin<Box<dyn Future<Output = Result<Answer, LookupError>> + Send>>;
type ScriptFn = dyn Fn(Value, String, u64) -> ScriptFuture + Send + Sync;

/// A module whose `lookup` is a closure of (resolved config, name, call number from 0).
pub struct ScriptedModule {
    id: &'static str,
    script: Box<ScriptFn>,
    self_test: Option<SelfTest>,
    pub calls: AtomicU64,
    pub names: Mutex<Vec<String>>,
}

impl ScriptedModule {
    pub fn new(
        id: &'static str,
        script: impl Fn(Value, String, u64) -> ScriptFuture + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            id,
            script: Box::new(script),
            self_test: None,
            calls: AtomicU64::new(0),
            names: Mutex::new(Vec::new()),
        })
    }

    pub fn with_self_test(
        id: &'static str,
        test: SelfTest,
        script: impl Fn(Value, String, u64) -> ScriptFuture + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            id,
            script: Box::new(script),
            self_test: Some(test),
            calls: AtomicU64::new(0),
            names: Mutex::new(Vec::new()),
        })
    }

    pub fn calls(&self) -> u64 {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl LookupModule for ScriptedModule {
    fn id(&self) -> &'static str {
        self.id
    }

    fn config_schema(&self) -> schemars::Schema {
        schemars::json_schema!({"type": "object"})
    }
    fn validate(&self, _cfg: &serde_json::Value) -> Result<(), String> {
        Ok(())
    }

    async fn lookup(&self, _ctx: &crate::LookupCtx, cfg: &Value, name: &str) -> Result<Answer, LookupError> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        lock(&self.names).push(name.to_owned());
        (self.script)(cfg.clone(), name.to_owned(), n).await
    }

    fn self_test(&self, _cfg: &Value) -> Option<SelfTest> {
        self.self_test.clone()
    }
}

/// How often [`CountedModule::factory`]'s modules were built and dropped.
#[derive(Debug, Default)]
pub struct ModuleCounters {
    pub made: AtomicU64,
    pub dropped: AtomicU64,
}

impl ModuleCounters {
    /// (built, dropped).
    pub fn get(&self) -> (u64, u64) {
        (
            self.made.load(Ordering::SeqCst),
            self.dropped.load(Ordering::SeqCst),
        )
    }
}

/// A module (id `counted`) with owned state that counts its builds and drops (#44); every
/// lookup answers Clean.
pub struct CountedModule {
    _state: Vec<u8>,
    counters: Arc<ModuleCounters>,
}

impl CountedModule {
    /// A registry factory building modules that own `state_bytes` bytes each.
    pub fn factory(state_bytes: usize, counters: Arc<ModuleCounters>) -> crate::registry::ModuleFactory {
        Arc::new(move || {
            counters.made.fetch_add(1, Ordering::SeqCst);
            Arc::new(Self {
                _state: vec![0; state_bytes],
                counters: Arc::clone(&counters),
            }) as Arc<dyn LookupModule>
        })
    }
}

impl Drop for CountedModule {
    fn drop(&mut self) {
        self.counters.dropped.fetch_add(1, Ordering::SeqCst);
    }
}

#[async_trait::async_trait]
impl LookupModule for CountedModule {
    fn id(&self) -> &'static str {
        "counted"
    }

    fn config_schema(&self) -> schemars::Schema {
        schemars::json_schema!({"type": "object"})
    }
    fn validate(&self, _cfg: &serde_json::Value) -> Result<(), String> {
        Ok(())
    }

    async fn lookup(
        &self,
        _ctx: &crate::LookupCtx,
        _cfg: &Value,
        _name: &str,
    ) -> Result<Answer, LookupError> {
        Ok(Answer {
            verdict: crate::Verdict::Clean,
            detail: None,
        })
    }
}
