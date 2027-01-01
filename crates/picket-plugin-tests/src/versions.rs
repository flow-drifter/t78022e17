//! A module that changes with its version, as one does while it is written.

use picket_provider_sdk::download::{
    CheckError, CheckOutcome, Ctx, DownloadModule, FileCheck, Normalized, ProviderCheck,
};
use serde_json::{Value, json};

/// - From version 2 on, `part` has the default "new" instead of "old".
/// - Version 3 refuses that default for a provider with `"strict": true`.
/// - Version 3 crashes at that default for a provider with `"crash": true`.
/// - Version 3 reads from another host than the others.
/// - Version 4 takes no provider with `"strict": true` at all.
/// - Version 5 marks `part` as a secret.
/// - Version 6 has a default that is longer than Picket's settings can be.
pub struct Module {
    pub number: u32,
    /// Its id: it can take the place of any module.
    pub id: &'static str,
}

impl Module {
    fn part(&self) -> String {
        match self.number {
            0 | 1 => "old".into(),
            6 => "x".repeat(70 << 10),
            _ => "new".into(),
        }
    }
}

#[async_trait::async_trait]
impl DownloadModule for Module {
    fn id(&self) -> &'static str {
        self.id
    }
    fn config_schema(&self) -> schemars::Schema {
        let format = if self.number == 5 { "password" } else { "text" };
        schemars::json_schema!({
            "type": "object",
            "properties": {
                "part": {"type": "string", "default": self.part(), "format": format},
                "strict": {"type": "boolean"},
                "crash": {"type": "boolean"}
            }
        })
    }
    fn location(&self, _: &Value) -> String {
        let host = if self.number == 3 { "other" } else { "lists" };
        format!("https://{host}.example/open")
    }
    fn default_files(&self) -> Vec<(String, Value)> {
        vec![("list".into(), json!({"format": "plain"}))]
    }
    fn normalize_config(&self, config: &Value) -> Result<Normalized, String> {
        if self.number == 3 && config["crash"] == true && config["part"] == "new" {
            std::process::abort();
        }
        if config["strict"] == true && (self.number == 4 || self.number == 3 && config["part"] == "new") {
            return Err(format!("version {} doesn't take this", self.number));
        }
        Ok(Normalized {
            config: config.clone(),
            notice: None,
        })
    }
    /// The list names the part, and how often the provider was checked since its source changed.
    async fn check(
        &self,
        ctx: &Ctx,
        config: &Value,
        state: Option<&Value>,
        feeds: &[FileCheck],
        _: &[String],
    ) -> Result<ProviderCheck, CheckError> {
        let checks = state.and_then(Value::as_u64).unwrap_or(0) + 1;
        let part = config["part"].as_str().unwrap_or("none");
        let mut files = Vec::new();
        for f in feeds {
            let mut list = ctx.stage_file().await?;
            list.write(format!("{part}.example\n").as_bytes()).await?;
            let list = list.finish().await?;
            let list = CheckOutcome::downloaded(list, None, ctx.now, Value::Null);
            files.push((f.file.clone(), Ok(list)));
        }
        Ok(ProviderCheck {
            state: checks.into(),
            files,
            ..Default::default()
        })
    }
}
