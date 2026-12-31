//! What a host needs to know about a module and about one configuration of it, as data: the answers
//! of the [`DownloadModule`] methods that aren't `async`. A host that doesn't link the module (it is a
//! program of its own, or isn't there right now) works with these instead of calling it.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{DownloadModule, FeedFormat};

/// What a module says of itself, whatever a provider's configuration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ModuleDescription {
    pub id: String,
    /// Its name for people. A plugin may say none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub config_schema: Value,
    pub receives_sqs_messages: bool,
    pub lists_files: bool,
    pub fixed_file: Option<String>,
    pub default_files: Vec<(String, Value)>,
    pub formats: Vec<FeedFormat>,
    pub default_feed: Value,
    pub max_concurrent: usize,
    pub keeps_slot_while_downloading: bool,
}

impl ModuleDescription {
    pub fn of(m: &dyn DownloadModule) -> Self {
        Self {
            id: m.id().to_owned(),
            name: m.display_name().map(str::to_owned),
            config_schema: m.config_schema().to_value(),
            receives_sqs_messages: m.receives_sqs_messages(),
            lists_files: m.lists_files(),
            fixed_file: m.fixed_file().map(str::to_owned),
            default_files: m.default_files(),
            formats: m.formats().to_vec(),
            default_feed: m.default_feed(),
            max_concurrent: m.max_concurrent(),
            keeps_slot_while_downloading: m.keeps_slot_while_downloading(),
        }
    }
}

/// What a module says of one configuration it accepts.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConfigDescription {
    /// The form to store, which the other fields are about.
    pub config: Value,
    /// Shown after the save.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
    pub location: String,
    pub epoch_key: String,
    pub pause_scope: String,
    pub can_list: bool,
    pub fixed_file: Option<String>,
    pub default_files: Vec<(String, Value)>,
}

impl ConfigDescription {
    /// `config` with its secret references in place; the error is
    /// [`DownloadModule::normalize_config`]'s.
    pub fn of(m: &dyn DownloadModule, config: &Value) -> Result<Self, String> {
        let normal = m.normalize_config(config)?;
        let config = normal.config;
        Ok(Self {
            notice: normal.notice,
            location: m.location(&config),
            epoch_key: m.epoch_key(&config),
            pause_scope: m.pause_scope(&config),
            can_list: m.can_list(&config),
            fixed_file: m.fixed_file_for(&config),
            default_files: m.default_files_for(&config),
            config,
        })
    }
}
