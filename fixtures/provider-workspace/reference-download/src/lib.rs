#![forbid(unsafe_code)]
use picket_provider_sdk::download::http::{Req, bad_status, check_url, etag_of};
use picket_provider_sdk::download::{
    CheckError, CheckOutcome, Ctx, DownloadModule, FileCheck, Listing, Normalized, ProviderCheck, config_of,
    parse_config,
};
use serde_json::Value;

#[derive(serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Config {
    /// The list's `https://` URL.
    url: String,
    /// The key that the list's server asks for, if any.
    #[serde(default)]
    #[schemars(extend("format" = "password"))]
    key: Option<String>,
}

/// A provider with one file, `domains.txt`: what its URL answers.
pub struct Example;

#[async_trait::async_trait]
impl DownloadModule for Example {
    fn id(&self) -> &'static str {
        "example_list"
    }
    fn display_name(&self) -> Option<&str> {
        Some("Example list")
    }
    fn config_schema(&self) -> schemars::Schema {
        picket_provider_sdk::schema_of::<Config>()
    }
    fn location(&self, cfg: &Value) -> String {
        cfg["url"].as_str().unwrap_or_default().to_owned()
    }
    fn lists_files(&self) -> bool {
        true
    }
    fn normalize_config(&self, cfg: &Value) -> Result<Normalized, String> {
        let parsed: Config = parse_config(cfg)?;
        check_url(&parsed.url)?;
        Ok(Normalized {
            config: cfg.clone(),
            notice: None,
        })
    }
    async fn check(
        &self,
        ctx: &Ctx,
        cfg: &Value,
        _: Option<&Value>,
        feeds: &[FileCheck],
        _: &[String],
    ) -> Result<ProviderCheck, CheckError> {
        let cfg: Config = config_of(cfg)?;
        let url = check_url(&cfg.url).map_err(|e| CheckError::Failed(anyhow::anyhow!(e)))?;
        let mut files = Vec::new();
        for f in feeds {
            let out = if f.file != "domains.txt" {
                Err(CheckError::Missing)
            } else {
                let mut req = Req::get(url.clone());
                if let Some(key) = &cfg.key {
                    req = req.credential("x-api-key", key)?;
                }
                let resp = ctx.http.send(req).await?;
                let version = etag_of(&resp);
                if resp.status != 200 {
                    Err(bad_status(&resp))
                } else if version.is_some() && version == f.last.as_ref().map(|l| l.version.clone()) {
                    // A matching ETag saves reading the body. Without one the file is staged again.
                    Ok(CheckOutcome::unchanged(0, "full"))
                } else {
                    let file = ctx.stage(resp).await?;
                    Ok(CheckOutcome::downloaded(file, version, ctx.now, Value::Null))
                }
            };
            files.push((f.file.clone(), out));
        }
        Ok(ProviderCheck {
            state: Value::Null,
            listing: Some(Listing {
                files: vec!["domains.txt".into()],
                whole: true,
                adds: false,
            }),
            files,
            ..Default::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use picket_provider_sdk::testkit::{Reply, Staging, TestServer, checked};

    #[tokio::test]
    async fn validates_and_stages_a_file() {
        assert!(Example.normalize_config(&serde_json::json!({})).is_err());
        assert!(
            Example
                .normalize_config(&serde_json::json!({"url": "http://lists.example/"}))
                .is_err()
        );
        let cfg = Example
            .normalize_config(&serde_json::json!({"url": "https://lists.example/domains.txt", "key": "k"}))
            .unwrap()
            .config;

        let srv = TestServer::start(&["lists.example"], |_| {
            Reply::ok("example.test\n").header("etag", "\"1\"")
        })
        .await;
        let staging = Staging::new();
        let ctx = staging.ctx(&srv);
        let mut feeds = [FileCheck {
            file: "domains.txt".into(),
            last: None,
        }];
        let mut result = Example.check(&ctx, &cfg, None, &feeds, &[]).await.unwrap();
        let (last, text) = checked(result.files.remove(0).1);
        assert_eq!(text, "example.test\n");
        assert_eq!(srv.seen()[0].path, "/domains.txt");
        assert_eq!(srv.seen()[0].header("x-api-key"), Some("k"));

        feeds[0].last = Some(last);
        let result = Example.check(&ctx, &cfg, None, &feeds, &[]).await.unwrap();
        assert!(matches!(result.files[0].1, Ok(CheckOutcome::Unchanged { .. })));
    }
}
