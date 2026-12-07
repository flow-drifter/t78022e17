#![forbid(unsafe_code)]
use picket_download::{
    CheckError, CheckOutcome, Ctx, DownloadModule, FileCheck, Listing, Normalized, ProviderCheck,
};
use serde_json::Value;

#[derive(serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Config {
    enabled: bool,
}

/// A provider with a deterministic local list for contract tests.
pub struct Example;

#[async_trait::async_trait]
impl DownloadModule for Example {
    fn id(&self) -> &'static str {
        "example_list"
    }
    fn config_schema(&self) -> schemars::Schema {
        schemars::schema_for!(Config)
    }
    fn location(&self, _: &Value) -> String {
        "example_list".into()
    }
    fn lists_files(&self) -> bool {
        true
    }
    fn normalize_config(&self, cfg: &Value) -> Result<Normalized, String> {
        let parsed: Config = serde_json::from_value(cfg.clone()).map_err(|e| e.to_string())?;
        if !parsed.enabled {
            return Err("enabled must be true".into());
        }
        Ok(Normalized {
            config: cfg.clone(),
            notice: None,
        })
    }
    async fn check(
        &self,
        ctx: &Ctx,
        _: &Value,
        _: Option<&Value>,
        feeds: &[FileCheck],
        _: &[String],
    ) -> Result<ProviderCheck, CheckError> {
        let mut files = Vec::new();
        for f in feeds {
            let out = if f.file != "domains.txt" {
                Err(CheckError::Missing)
            } else if f.last.as_ref().is_some_and(|l| l.version == "1") {
                Ok(CheckOutcome::Unchanged {
                    state: None,
                    observed: vec![],
                    file: None,
                    bytes: 0,
                    method: "full",
                })
            } else {
                let mut writer = ctx.stage_file().await?;
                writer.write(b"example.test\n").await?;
                Ok(CheckOutcome::Changed {
                    updated_at: ctx.now,
                    version: "1".into(),
                    state: Value::Null,
                    change_times: vec![],
                    file: writer.finish().await?,
                    bytes: 13,
                    method: "full",
                })
            };
            files.push((f.file.clone(), out));
        }
        Ok(ProviderCheck {
            state: Value::Null,
            listing: Some(Listing {
                files: vec!["domains.txt".into()],
                whole: true,
            }),
            files,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    #[tokio::test]
    async fn registers_validates_and_stages_a_file() {
        let mut r = picket_download::Registry::empty();
        r.register(Arc::new(Example)).unwrap();
        assert!(r.register(Arc::new(Example)).is_err());
        assert!(r.normalize("example_list", &serde_json::json!({})).is_err());
        let cfg = r
            .normalize("example_list", &serde_json::json!({"enabled":true}))
            .unwrap()
            .config;
        let dir = tempfile::tempdir().unwrap();
        let ctx = Ctx::new(
            picket_download::client::Http::new(Default::default()).unwrap(),
            "example",
            dir.path(),
            1024,
            Default::default(),
        );
        let result = r
            .get("example_list")
            .unwrap()
            .check(
                &ctx,
                &cfg,
                None,
                &[FileCheck {
                    file: "domains.txt".into(),
                    last: None,
                }],
                &[],
            )
            .await
            .unwrap();
        let CheckOutcome::Changed { file, .. } = result.files[0].1.as_ref().unwrap() else {
            panic!("expected staged content")
        };
        assert_eq!(std::fs::read(file.path()).unwrap(), b"example.test\n");
    }
}
