//! A lookup module that Core doesn't link: a program of its own (a plugin).
//!
//! [`Plugin`] stands in for it everywhere a module is asked for. Lookups go to the [`Runner`]. The methods
//! that aren't `async` never do: they answer from what the plugin said of itself and of each configuration,
//! which Core stores ([`picket_api::answers`]). A configuration is known by its form with
//! placeholders for the secrets. A plugin that is missing or damaged has no runner, and
//! [`Plugin::waiting`] says why.
//!
//! Only Core has plugins. The edge uses the same [`Registry`](crate::Registry) without any.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

pub use picket_api::answers::Declined;
use picket_api::answers::{Answer as Said, Answers, check_schema};
pub use picket_provider_sdk::lookup::{ConfigDescription, ModuleDescription};
use serde_json::Value;
use tokio::time::Instant;

use crate::{Answer, BatchSettings, LookupCtx, LookupError, LookupModule, SelfTest, check_name, cron};

/// The longest a plugin takes to describe one configuration.
const DESCRIBE_DEADLINE: Duration = Duration::from_secs(20);
/// The most a description of a module may hold, as JSON.
const MAX_MODULE_DESCRIPTION: usize = 256 * 1024;

/// Runs a plugin's module.
#[async_trait::async_trait]
pub trait Runner: Send + Sync {
    /// [`ConfigDescription::of`] in the plugin.
    async fn describe(&self, config: &Value) -> Result<ConfigDescription, Declined>;
    /// [`LookupModule::lookup`] for one name, or [`LookupModule::lookup_batch`].
    async fn lookup(
        &self,
        ctx: &LookupCtx,
        config: &Value,
        names: &[&str],
        batch: bool,
    ) -> Result<BTreeMap<String, Answer>, LookupError>;
    /// Why it doesn't get anywhere, once it keeps failing before it answers anything.
    fn failing(&self) -> Option<String> {
        None
    }
    /// How often it crashed, once it does so again and again and is asked nothing most of the time.
    fn held_back(&self) -> Option<u32> {
        None
    }
    /// The end of the pause after a crash: until then it is asked nothing.
    fn paused_until(&self) -> Option<Instant> {
        None
    }
}

/// Why a lookup would ask nothing now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unasked {
    /// The plugin can't run ([`Plugin::waiting`]).
    Missing,
    /// It has crashed ([`Runner::paused_until`]).
    Paused { until: Instant },
}

pub struct Plugin {
    identity: String,
    module: ModuleDescription,
    runner: Result<Arc<dyn Runner>, String>,
    answers: Answers<ConfigDescription>,
}

impl Plugin {
    /// `identity` tells this build of the plugin from any other. `module` and `stored`, by configuration, have
    /// been checked. `runner` is the reason when there is none, a sentence without its full stop.
    pub fn new(
        identity: String,
        module: ModuleDescription,
        stored: impl IntoIterator<Item = (Value, Arc<ConfigDescription>)>,
        runner: Result<Arc<dyn Runner>, String>,
    ) -> Self {
        Self {
            identity,
            module,
            runner,
            answers: Answers::new(stored),
        }
    }

    /// The same plugin without its program, for the reason `why`: it answers for the stored configurations.
    pub fn without_program(&self, why: String) -> Self {
        let stored = self.answers.stored();
        Self::new(self.identity.clone(), self.module.clone(), stored, Err(why))
    }

    pub fn identity(&self) -> &str {
        &self.identity
    }

    /// Why the plugin can't run; its providers wait for it.
    pub fn waiting(&self) -> Option<&str> {
        self.runner.as_ref().err().map(String::as_str)
    }

    /// Why the plugin runs, but doesn't get anywhere ([`Runner::failing`]).
    pub fn failing(&self) -> Option<String> {
        self.runner.as_ref().ok()?.failing()
    }

    /// How often the plugin crashed, once its lookups fall behind for it ([`Runner::held_back`]).
    pub fn held_back(&self) -> Option<u32> {
        self.runner.as_ref().ok()?.held_back()
    }

    /// Whether a lookup would ask nothing now, and why. Whoever has names that can wait then leaves them where
    /// they are.
    pub fn unasked(&self) -> Option<Unasked> {
        match &self.runner {
            Ok(runner) => runner.paused_until().map(|until| Unasked::Paused { until }),
            Err(_) => Some(Unasked::Missing),
        }
    }

    /// Has the plugin describe `config`, with placeholders for its secrets, so that the methods that aren't
    /// `async` can answer for it. A refusal is an answer too, until [`Self::forget_refusal`].
    pub async fn describe(&self, config: &Value) {
        let Ok(runner) = &self.runner else { return };
        if matches!(self.answers.known(config), Some(Ok(_))) {
            return;
        }
        let answer = match tokio::time::timeout(DESCRIBE_DEADLINE, runner.describe(config)).await {
            // What the host can't work with stays so, however often it is asked.
            Ok(said) => said.and_then(|d| check_config(&d).map(|()| Arc::new(d)).map_err(Declined::Refused)),
            Err(_) => Err(Declined::Unanswered(
                "the plugin didn't answer in time: save again, or look at its log".into(),
            )),
        };
        self.answers.tell(config, None, answer);
    }

    /// [`Answers::keep`]
    pub fn keep(&self, config: &Value) {
        self.answers.keep(config, |_| config.clone());
    }

    /// Asks again the next time: a refusal may have been the plugin's bad moment.
    pub fn forget_refusal(&self, config: &Value) {
        self.answers.forget_refusal(config);
    }

    /// What the plugin said of `config`, if it was asked.
    pub fn answer(&self, config: &Value) -> Option<Said<ConfigDescription>> {
        self.answers.of(&self.module.id, config, self.runner.is_ok())
    }

    /// What the plugin said of `config`, if it accepted it.
    pub fn described(&self, config: &Value) -> Option<Arc<ConfigDescription>> {
        self.answer(config)?.ok()
    }

    /// `configs` are those that are stored now.
    pub fn stored_now<'a>(&self, configs: impl IntoIterator<Item = &'a Value>) {
        self.answers.stored_now(configs);
    }

    async fn run(
        &self,
        ctx: &LookupCtx,
        config: &Value,
        names: &[&str],
        batch: bool,
    ) -> Result<BTreeMap<String, Answer>, LookupError> {
        match &self.runner {
            Ok(runner) => runner.lookup(ctx, config, names, batch).await,
            // Nothing is asked: the names wait for the plugin.
            Err(why) => Err(LookupError::RouteUnavailable(why.clone())),
        }
    }
}

#[async_trait::async_trait]
impl LookupModule for Plugin {
    fn id(&self) -> &str {
        &self.module.id
    }
    fn display_name(&self) -> Option<&str> {
        self.module.name.as_deref()
    }
    fn config_schema(&self) -> schemars::Schema {
        schemars::Schema::try_from(self.module.config_schema.clone()).unwrap_or_default()
    }
    fn validate(&self, config: &Value) -> Result<(), String> {
        match (self.answer(config), self.waiting()) {
            (Some(answer), _) => answer.map(|_| ()).map_err(|e| e.to_string()),
            (None, Some(why)) => Err(why.to_owned()),
            // It was replaced after the save asked.
            (None, None) => Err("the plugin hasn't checked these settings yet: save again".into()),
        }
    }
    async fn lookup(&self, ctx: &LookupCtx, config: &Value, name: &str) -> Result<Answer, LookupError> {
        let mut answers = self.run(ctx, config, &[name], false).await?;
        answers.remove(name).ok_or_else(no_answer)
    }
    fn batch_settings(&self, config: &Value) -> Option<BatchSettings> {
        self.described(config)?.batch
    }
    async fn lookup_batch(
        &self,
        ctx: &LookupCtx,
        config: &Value,
        names: &[&str],
    ) -> Result<BTreeMap<String, Answer>, LookupError> {
        self.run(ctx, config, names, true).await
    }
    fn self_test(&self, config: &Value) -> Option<SelfTest> {
        self.described(config)?.self_test.clone()
    }
}

/// The plugin answered, but not for the name that it was asked about.
pub fn no_answer() -> LookupError {
    LookupError::Failed(anyhow::anyhow!("the plugin gave no answer for the name"))
}

/// Refuses a description of a module that the host couldn't work with.
pub fn check_module(m: &ModuleDescription) -> Result<(), String> {
    picket_provider_sdk::check_module_id(&m.id)?;
    if let Some(name) = &m.name {
        picket_provider_sdk::check_module_name(name)?;
    }
    let size = m.config_schema.to_string().len();
    if size > MAX_MODULE_DESCRIPTION {
        return Err(format!(
            "the plugin's schema is over {} KiB",
            MAX_MODULE_DESCRIPTION / 1024
        ));
    }
    check_schema(&m.config_schema)
}

/// Refuses a description of a configuration that the host couldn't work with.
pub fn check_config(d: &ConfigDescription) -> Result<(), String> {
    let Some(test) = &d.self_test else {
        return Ok(());
    };
    if check_name(&test.name).is_none() {
        return Err("the name of the plugin's self-test isn't a name to look up".into());
    }
    cron::parse_cron(&test.cron)
        .map(|_| ())
        .map_err(|e| format!("the schedule of the plugin's self-test: {e}"))
}
