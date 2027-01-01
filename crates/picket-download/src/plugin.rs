//! A download module that Core doesn't link: a program of its own (a plugin).
//!
//! [`Plugin`] stands in for it everywhere a module is asked for. Its `async` methods go to the
//! [`Runner`]; the others never do: they answer from the plugin's [`ModuleDescription`] and from one
//! [`ConfigDescription`] per configuration, which the host stores. A plugin that is missing or damaged
//! keeps answering for the configurations it knew: it has no runner, and [`Plugin::waiting`] says why.
//!
//! A configuration that the plugin hasn't described is refused, never asked about there: the caller may
//! hold a database transaction. [`unasked`] tells the caller which those were, so that it can go
//! back, ask ([`Registry::ask`](crate::Registry::ask)) and try again.
//!
//! The descriptions come from a program that may be wrong. They are checked and bounded once, as they
//! arrive ([`check_module`], [`check_config`]).

use std::sync::Arc;
use std::time::Duration;

use picket_api::answers::{Answer, Answers, check_schema};
use serde_json::Value;

use crate::{
    ChangeTime, CheckError, ConfigDescription, Ctx, DownloadModule, FeedFormat, FileCheck, ModuleDescription,
    Normalized, ProviderCheck, glob,
};

/// The longest a plugin takes to describe one configuration.
const DESCRIBE_DEADLINE: Duration = Duration::from_secs(20);
/// The most a description of a module may hold, as JSON.
pub const MAX_MODULE_DESCRIPTION: usize = 256 * 1024;
/// The most a description of a configuration may hold, as JSON: the configuration itself has at most
/// 64 KiB.
pub const MAX_CONFIG_DESCRIPTION: usize = 128 * 1024;
/// The longest location, epoch key, pause scope or notice.
const MAX_TEXT: usize = 4096;
const MAX_DEFAULT_FILES: usize = 256;
/// The most checks of one plugin at once: all that feed checks have.
const MAX_CONCURRENT: usize = 4;

/// Runs a plugin's module, one call at a time or several at once. The arguments and results are
/// those of [`DownloadModule`]'s methods, `config`'s secrets resolved except for `describe`.
#[async_trait::async_trait]
pub trait Runner: Send + Sync {
    /// [`ConfigDescription::of`] in the plugin.
    async fn describe(&self, config: &Value) -> Result<ConfigDescription, Declined>;
    async fn check(
        &self,
        ctx: &Ctx,
        config: &Value,
        state: Option<&Value>,
        feeds: &[FileCheck],
        select: &[String],
    ) -> Result<ProviderCheck, CheckError>;
    async fn history(&self, ctx: &Ctx, config: &Value, file: &str) -> anyhow::Result<Vec<ChangeTime>>;
    async fn maintain(&self, ctx: &Ctx, config: &Value, task: &str) -> anyhow::Result<()>;
}

pub use picket_api::answers::{Declined, Question, unasked};

pub struct Plugin {
    identity: String,
    module: ModuleDescription,
    runner: Result<Arc<dyn Runner>, String>,
    answers: Answers<ConfigDescription>,
}

impl Plugin {
    /// `identity` tells this build of the plugin from any other, whatever version either says it has:
    /// an answer counts only for the build that gave it. `module` and `stored` have been checked.
    /// `runner` is the reason when there is none, a sentence without its full stop.
    pub fn new(
        identity: String,
        module: ModuleDescription,
        stored: impl IntoIterator<Item = ConfigDescription>,
        runner: Result<Arc<dyn Runner>, String>,
    ) -> Self {
        let stored = stored.into_iter().map(|d| (d.config.clone(), Arc::new(d)));
        Self {
            identity,
            module,
            runner,
            answers: Answers::new(stored),
        }
    }

    /// The same plugin without its program, for the reason `why`: it answers for the stored configurations.
    pub fn without_program(&self, why: String) -> Self {
        let stored = self
            .answers
            .stored()
            .into_iter()
            .map(|(config, d)| ConfigDescription {
                config,
                ..d.as_ref().clone()
            });
        Self::new(self.identity.clone(), self.module.clone(), stored, Err(why))
    }

    pub fn identity(&self) -> &str {
        &self.identity
    }

    /// Why the plugin can't run; its providers wait for it.
    pub fn waiting(&self) -> Option<&str> {
        self.runner.as_ref().err().map(String::as_str)
    }

    /// Has the plugin describe `config`, so that the methods that aren't `async` can answer for it. A
    /// refusal is an answer too: [`DownloadModule::normalize_config`] gives it until
    /// [`Self::forget_refusal`].
    pub async fn describe(&self, config: &Value) {
        let Ok(runner) = &self.runner else { return };
        if matches!(self.answers.known(config), Some(Ok(_))) {
            return;
        }
        let answer = match tokio::time::timeout(DESCRIBE_DEADLINE, runner.describe(config)).await {
            // What Core can't work with stays so, however often it is asked.
            Ok(Ok(d)) => check_config(&d, &self.module.formats)
                .map(|()| Arc::new(d))
                .map_err(Declined::Refused),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(Declined::Unanswered(
                "the plugin didn't answer in time: save again, or look at its log".into(),
            )),
        };
        let normal = answer.as_ref().ok().map(|d| d.config.clone());
        self.answers.tell(config, normal.as_ref(), answer);
    }

    /// [`Answers::keep`]
    pub fn keep(&self, config: &Value) {
        self.answers.keep(config, |d| d.config.clone());
    }

    /// Asks again the next time: a refusal may have been the plugin's bad moment.
    pub fn forget_refusal(&self, config: &Value) {
        self.answers.forget_refusal(config);
    }

    /// What the plugin said of `config`, if it was asked.
    pub fn answer(&self, config: &Value) -> Option<Answer<ConfigDescription>> {
        self.answers.of(&self.module.id, config, self.runner.is_ok())
    }

    /// What the plugin said of `config`, if it accepted it.
    pub fn described(&self, config: &Value) -> Option<Arc<ConfigDescription>> {
        self.answer(config)?.ok()
    }

    /// `configs` are those that are stored now: their answers stay, and any other is only one of the
    /// latest.
    pub fn stored_now<'a>(&self, configs: impl IntoIterator<Item = &'a Value>) {
        self.answers.stored_now(configs);
    }
}

#[async_trait::async_trait]
impl DownloadModule for Plugin {
    fn id(&self) -> &str {
        &self.module.id
    }
    fn display_name(&self) -> Option<&str> {
        self.module.name.as_deref()
    }
    fn config_schema(&self) -> schemars::Schema {
        schemars::Schema::try_from(self.module.config_schema.clone()).unwrap_or_default()
    }
    fn receives_sqs_messages(&self) -> bool {
        self.module.receives_sqs_messages
    }
    fn lists_files(&self) -> bool {
        self.module.lists_files
    }
    fn fixed_file(&self) -> Option<&str> {
        self.module.fixed_file.as_deref()
    }
    fn default_files(&self) -> Vec<(String, Value)> {
        self.module.default_files.clone()
    }
    fn formats(&self) -> &[FeedFormat] {
        &self.module.formats
    }
    fn default_feed(&self) -> Value {
        self.module.default_feed.clone()
    }
    fn max_concurrent(&self) -> usize {
        self.module.max_concurrent
    }
    fn keeps_slot_while_downloading(&self) -> bool {
        self.module.keeps_slot_while_downloading
    }
    /// The host doesn't ask the plugin.
    fn keeps_state_after_edit(&self) -> bool {
        false
    }

    fn normalize_config(&self, config: &Value) -> Result<Normalized, String> {
        match (self.answer(config), self.waiting()) {
            (Some(answer), _) => answer.map_err(|e| e.to_string()).map(|d| Normalized {
                config: d.config.clone(),
                notice: d.notice.clone(),
            }),
            (None, Some(why)) => Err(why.to_owned()),
            // It was replaced after the save asked.
            (None, None) => Err("the plugin hasn't checked these settings yet: save again".into()),
        }
    }
    fn location(&self, config: &Value) -> String {
        self.described(config)
            .map(|d| d.location.clone())
            .unwrap_or_default()
    }
    fn epoch_key(&self, config: &Value) -> String {
        self.described(config)
            .map(|d| d.epoch_key.clone())
            .unwrap_or_default()
    }
    fn pause_scope(&self, config: &Value) -> String {
        self.described(config)
            .map_or_else(|| self.module.id.clone(), |d| d.pause_scope.clone())
    }
    fn can_list(&self, config: &Value) -> bool {
        self.described(config)
            .map_or(self.module.lists_files, |d| d.can_list)
    }
    fn fixed_file_for(&self, config: &Value) -> Option<String> {
        self.described(config)
            .map_or_else(|| self.module.fixed_file.clone(), |d| d.fixed_file.clone())
    }
    fn default_files_for(&self, config: &Value) -> Vec<(String, Value)> {
        self.described(config)
            .map_or_else(|| self.default_files(), |d| d.default_files.clone())
    }
    /// The host's own rule: the plugin's files are names to it.
    fn check_file(&self, _config: &Value, file: &str, pattern: bool) -> Result<(), String> {
        if pattern && glob::is_glob(file) {
            glob::check(file)
        } else {
            check_name(file)
        }
    }

    async fn check(
        &self,
        ctx: &Ctx,
        config: &Value,
        state: Option<&Value>,
        feeds: &[FileCheck],
        select: &[String],
    ) -> Result<ProviderCheck, CheckError> {
        match &self.runner {
            Ok(r) => r.check(ctx, config, state, feeds, select).await,
            Err(why) => Err(CheckError::Failed(anyhow::anyhow!("{why}"))),
        }
    }
    async fn history(&self, ctx: &Ctx, config: &Value, file: &str) -> anyhow::Result<Vec<ChangeTime>> {
        match &self.runner {
            Ok(r) => r.history(ctx, config, file).await,
            Err(why) => Err(anyhow::anyhow!("{why}")),
        }
    }
    async fn maintain(&self, ctx: &Ctx, config: &Value, task: &str) -> anyhow::Result<()> {
        match &self.runner {
            Ok(r) => r.maintain(ctx, config, task).await,
            Err(why) => Err(anyhow::anyhow!("{why}")),
        }
    }
}

fn check_name(file: &str) -> Result<(), String> {
    if file.trim().is_empty() || file.len() > glob::MAX_LITERAL || file.chars().any(char::is_control) {
        Err("a file is 1 to 1024 bytes, without control characters".into())
    } else {
        Ok(())
    }
}

fn check_size(what: &impl serde::Serialize, max: usize) -> Result<(), String> {
    let size = serde_json::to_vec(what).map_err(|e| e.to_string())?.len();
    if size > max {
        return Err(format!("the plugin's description is over {} KiB", max / 1024));
    }
    Ok(())
}

fn check_template(what: &str, feed: &Value, formats: &[FeedFormat]) -> Result<(), String> {
    let Some(feed) = feed.as_object() else {
        return Err(format!("the settings of {what} aren't an object"));
    };
    let Some(format) = feed.get("format") else {
        return Ok(());
    };
    match serde_json::from_value::<FeedFormat>(format.clone()) {
        Ok(f) if formats.contains(&f) => Ok(()),
        _ => Err(format!(
            "{what} has a format that the plugin doesn't name: {format}"
        )),
    }
}

fn check_default_files(files: &[(String, Value)], formats: &[FeedFormat]) -> Result<(), String> {
    if files.len() > MAX_DEFAULT_FILES {
        return Err(format!(
            "the plugin names more than {MAX_DEFAULT_FILES} default files"
        ));
    }
    for (file, feed) in files {
        check_name(file).map_err(|e| format!("a default file of the plugin: {e}"))?;
        check_template(&format!("the plugin's default file {file:?}"), feed, formats)?;
    }
    Ok(())
}

/// Refuses a description of a module that the host couldn't work with.
pub fn check_module(m: &ModuleDescription) -> Result<(), String> {
    picket_provider_sdk::check_module_id(&m.id)?;
    if let Some(name) = &m.name {
        picket_provider_sdk::check_module_name(name)?;
    }
    check_size(m, MAX_MODULE_DESCRIPTION)?;
    check_schema(&m.config_schema)?;
    if m.formats.is_empty() {
        return Err("the plugin names no format".into());
    }
    check_template("the plugin's default feed", &m.default_feed, &m.formats)?;
    if !(1..=MAX_CONCURRENT).contains(&m.max_concurrent) {
        return Err(format!(
            "the plugin's checks at once must be 1 to {MAX_CONCURRENT}"
        ));
    }
    if let Some(f) = &m.fixed_file {
        check_name(f)?;
    }
    check_default_files(&m.default_files, &m.formats)
}

/// Refuses a description of a configuration that the host couldn't work with. `formats` are the module's.
pub fn check_config(d: &ConfigDescription, formats: &[FeedFormat]) -> Result<(), String> {
    check_size(d, MAX_CONFIG_DESCRIPTION)?;
    if !d.config.is_object() {
        return Err("the plugin's normal form of the settings isn't an object".into());
    }
    let texts = [
        Some(&d.location),
        Some(&d.epoch_key),
        Some(&d.pause_scope),
        d.notice.as_ref(),
    ];
    for text in texts.into_iter().flatten() {
        if text.len() > MAX_TEXT || text.chars().any(char::is_control) {
            return Err(format!(
                "a text in the plugin's description is over {MAX_TEXT} bytes or has control characters"
            ));
        }
    }
    if d.pause_scope.is_empty() {
        return Err("the plugin names no pause scope".into());
    }
    if let Some(f) = &d.fixed_file {
        check_name(f)?;
    }
    check_default_files(&d.default_files, formats)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use picket_api::answers::MAX_ASKED;

    use super::*;
    use crate::Registry;

    fn module() -> ModuleDescription {
        ModuleDescription {
            name: None,
            id: "sample".into(),
            config_schema: json!({"type": "object", "properties": {"url": {"type": "string"}}}),
            receives_sqs_messages: false,
            lists_files: false,
            fixed_file: None,
            default_files: vec![("list.txt".into(), json!({}))],
            formats: vec![FeedFormat::Plain],
            default_feed: json!({"format": "plain"}),
            max_concurrent: 2,
            keeps_slot_while_downloading: false,
        }
    }

    fn config(config: Value) -> ConfigDescription {
        ConfigDescription {
            config,
            notice: Some("converted".into()),
            location: "https://lists.example/".into(),
            epoch_key: "key".into(),
            pause_scope: "lists.example".into(),
            can_list: true,
            fixed_file: None,
            default_files: vec![],
        }
    }

    /// Accepts `{"url": "good"}` as `{"url": "normal"}`, never answers `hang` and refuses the rest.
    struct Answers;

    #[async_trait::async_trait]
    impl Runner for Answers {
        async fn describe(&self, c: &Value) -> Result<ConfigDescription, Declined> {
            match c["url"].as_str() {
                Some("good" | "normal") => Ok(config(json!({"url": "normal"}))),
                Some("hang") => std::future::pending().await,
                Some("wrong") => Ok(config(json!(["not an object"]))),
                _ => Err(Declined::Refused("url: not that one".into())),
            }
        }
        async fn check(
            &self,
            _: &Ctx,
            _: &Value,
            _: Option<&Value>,
            _: &[FileCheck],
            _: &[String],
        ) -> Result<ProviderCheck, CheckError> {
            Err(CheckError::Missing)
        }
        async fn history(&self, _: &Ctx, _: &Value, _: &str) -> anyhow::Result<Vec<ChangeTime>> {
            Ok(vec![])
        }
        async fn maintain(&self, _: &Ctx, _: &Value, _: &str) -> anyhow::Result<()> {
            Ok(())
        }
    }

    fn running() -> Registry {
        let registry = Registry::empty();
        let plugin = Plugin::new("a".into(), module(), [], Ok(Arc::new(Answers)));
        registry.set_plugin(Arc::new(plugin)).unwrap();
        registry
    }

    #[tokio::test(start_paused = true)]
    async fn a_question_nobody_asked_yet_is_reported_and_answered_later() {
        let registry = running();
        let normal = |url: &str| unasked(|| registry.normalize("sample", &json!({"url": url})));
        let (refused, questions) = normal("good");
        assert!(refused.unwrap_err().contains("save again"));
        assert_eq!(questions.len(), 1);
        registry.ask(&questions).await;
        let (answer, questions) = normal("good");
        let answer = answer.unwrap();
        assert_eq!(
            (answer.config, answer.notice),
            (json!({"url": "normal"}), Some("converted".into()))
        );
        assert!(questions.is_empty());
        assert!(normal("normal").1.is_empty(), "its normal form is known with it");
        assert_eq!(
            registry.pause_scope("sample", &json!({"url": "good"})),
            "lists.example"
        );

        for (url, why) in [
            ("other", "not that one"),
            ("hang", "in time"),
            ("wrong", "isn't an object"),
        ] {
            registry.ask(&normal(url).1).await;
            let (refused, questions) = normal(url);
            assert!(refused.unwrap_err().contains(why), "{url}");
            assert!(questions.is_empty(), "a refusal is an answer");
            registry
                .plugin("sample")
                .unwrap()
                .forget_refusal(&json!({"url": url}));
            assert_eq!(normal(url).1.len(), 1, "until it is forgotten");
        }
    }

    /// One save's bad luck isn't another's, and only stored configurations are kept for good.
    #[tokio::test]
    async fn answers_that_are_in_use_stay() {
        struct Fails;
        #[async_trait::async_trait]
        impl Runner for Fails {
            async fn describe(&self, c: &Value) -> Result<ConfigDescription, Declined> {
                if c["first"] == true {
                    return Ok(config(c.clone()));
                }
                Err(Declined::Refused("no".into()))
            }
            async fn check(
                &self,
                _: &Ctx,
                _: &Value,
                _: Option<&Value>,
                _: &[FileCheck],
                _: &[String],
            ) -> Result<ProviderCheck, CheckError> {
                Err(CheckError::Missing)
            }
            async fn history(&self, _: &Ctx, _: &Value, _: &str) -> anyhow::Result<Vec<ChangeTime>> {
                Ok(vec![])
            }
            async fn maintain(&self, _: &Ctx, _: &Value, _: &str) -> anyhow::Result<()> {
                Ok(())
            }
        }
        let plugin = Plugin::new("a".into(), module(), [], Ok(Arc::new(Fails)));
        let used = json!({"first": true});
        plugin.describe(&used).await;
        let no = Declined::Unanswered("no".into());
        plugin.answers.tell(&used, None, Err(no));
        assert!(
            plugin.described(&used).is_some(),
            "a later refusal doesn't replace it"
        );
        plugin.stored_now([&used]);
        for n in 0..2 * MAX_ASKED {
            plugin
                .answers
                .tell(&json!({"n": n}), None, Ok(Arc::new(config(json!({"n": n})))));
        }
        assert!(plugin.described(&used).is_some());
        assert!(plugin.described(&json!({"n": 0})).is_none());
        let latest = json!({"n": 2 * MAX_ASKED - 1});
        assert!(plugin.described(&latest).is_some());
        // No longer stored, but a save may just be storing it again.
        plugin.stored_now([&latest]);
        assert!(plugin.described(&used).is_some());
        assert_eq!(plugin.answers.stored().len(), 1);
    }

    #[test]
    fn a_plugin_without_a_program_answers_for_what_it_knew() {
        let known = json!({"url": "normal"});
        let waiting = Plugin::new(
            "a".into(),
            module(),
            [config(known.clone())],
            Err("it isn't there".into()),
        );
        let registry = Registry::empty();
        registry.set_plugin(Arc::new(waiting)).unwrap();
        assert_eq!(registry.waiting("sample").as_deref(), Some("it isn't there"));
        let (answers, questions) = unasked(|| {
            (
                registry.normalize("sample", &known),
                registry.normalize("sample", &json!({"url": "good"})),
            )
        });
        assert_eq!(answers.0.unwrap().config, known);
        assert!(answers.1.unwrap_err().starts_with("it isn't there"));
        assert!(questions.is_empty(), "there is nobody to ask");
    }

    #[test]
    fn descriptions_are_checked_and_bounded() {
        check_module(&module()).unwrap();
        let long = "x".repeat(MAX_MODULE_DESCRIPTION);
        let bad: [fn(&mut ModuleDescription); 13] = [
            |m| m.name = Some(" ".into()),
            |m| m.name = Some("a\u{1b}b".into()),
            |m| m.name = Some("x".repeat(129)),
            |m| m.default_feed = json!({"format": "hosts"}),
            |m| m.id = "No".into(),
            |m| m.config_schema = json!({"type": "string"}),
            |m| m.config_schema = json!({"type": "object", "properties": {"url": 1}}),
            |m| m.formats.clear(),
            |m| m.default_feed = json!(null),
            |m| m.max_concurrent = 0,
            |m| m.max_concurrent = 5,
            |m| m.fixed_file = Some(" ".into()),
            |m| m.default_files = vec![("a\nb".into(), json!({}))],
        ];
        for (i, change) in bad.iter().enumerate() {
            let mut m = module();
            change(&mut m);
            assert!(check_module(&m).is_err(), "{i}");
        }
        let mut m = module();
        m.default_feed = json!({"name": long});
        assert!(check_module(&m).unwrap_err().contains("256 KiB"));

        let formats = [FeedFormat::Plain];
        check_config(&config(json!({})), &formats).unwrap();
        let bad: [fn(&mut ConfigDescription); 7] = [
            |d| d.default_files = vec![("a".into(), json!({"format": "hosts"}))],
            |d| d.config = json!("text"),
            |d| d.config = json!({"a": "x".repeat(MAX_CONFIG_DESCRIPTION)}),
            |d| d.location = "x".repeat(MAX_TEXT + 1),
            |d| d.epoch_key = "a\u{7}".into(),
            |d| d.pause_scope = String::new(),
            |d| d.default_files = vec![("a".into(), json!([]))],
        ];
        for (i, change) in bad.iter().enumerate() {
            let mut d = config(json!({}));
            change(&mut d);
            assert!(check_config(&d, &formats).is_err(), "{i}");
        }
    }
}
