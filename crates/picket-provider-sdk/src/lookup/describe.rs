//! What a host needs to know about a lookup module and about one configuration of it, as data: the answers
//! of the [`LookupModule`] methods that aren't `async`. A host that doesn't link the module works with
//! these instead of calling it. Presets aren't among them.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{BatchSettings, LookupModule, SelfTest};

/// What a module says of itself, whatever a provider's configuration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ModuleDescription {
    pub id: String,
    /// Its name for people. A plugin may say none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub config_schema: Value,
}

impl ModuleDescription {
    pub fn of(m: &dyn LookupModule) -> Self {
        Self {
            id: m.id().to_owned(),
            name: m.display_name().map(str::to_owned),
            config_schema: m.config_schema().to_value(),
        }
    }
}

/// What a module says of one configuration it accepts.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConfigDescription {
    pub batch: Option<BatchSettings>,
    pub self_test: Option<SelfTest>,
}

impl ConfigDescription {
    /// `config` with placeholders for its secrets; the error is [`LookupModule::validate`]'s.
    pub fn of(m: &dyn LookupModule, config: &Value) -> Result<Self, String> {
        m.validate(config)?;
        Ok(Self {
            batch: m.batch_settings(config),
            self_test: m.self_test(config),
        })
    }
}
