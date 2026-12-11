#![forbid(unsafe_code)]
use std::time::Duration;

use picket_provider_sdk::lookup::{
    Answer, Expect, HttpRequest, LookupCtx, LookupError, LookupModule, SelfTest, Verdict,
};
use serde_json::Value;

/// A provider answering `GET <url><name>` with `{"verdict": "block" | "clean" | "unknown"}`,
/// authenticated by an `x-api-key` header.
pub struct Example;

#[derive(serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Config {
    /// The API's `https://` URL with a path (`https://api.example/v1/`); the name is appended.
    url: String,
    /// The API key, as a `${secret:name}` reference.
    key: String,
}

#[derive(serde::Deserialize)]
struct Reply {
    verdict: String,
}

/// An `https://` URL whose host already ends in a `/`: the name appended to it lands in the path
/// and can't extend or replace the host the API key is sent to (`https://api.example` followed
/// by `evil.test` would be `https://api.exampleevil.test`).
fn check_url(url: &str) -> Result<(), String> {
    match url.strip_prefix("https://") {
        Some(rest) if rest.split_once('/').is_some_and(|(host, _)| !host.is_empty()) => Ok(()),
        _ => Err("url must be https:// with a path, such as https://api.example/v1/".into()),
    }
}

/// Checks a stored config, its secrets replaced by placeholders: what the host runs on save.
pub fn validate(cfg: &Value) -> Result<(), String> {
    let c: Config = serde_json::from_value(cfg.clone()).map_err(|e| e.to_string())?;
    check_url(&c.url)?;
    if c.key.is_empty() {
        return Err("key is required".into());
    }
    Ok(())
}

#[async_trait::async_trait]
impl LookupModule for Example {
    fn id(&self) -> &'static str {
        "example_lookup"
    }
    fn config_schema(&self) -> schemars::Schema {
        picket_provider_sdk::schema_of::<Config>()
    }
    async fn lookup(&self, ctx: &LookupCtx, cfg: &Value, name: &str) -> Result<Answer, LookupError> {
        let failed = |e: String| LookupError::Failed(anyhow::anyhow!(e));
        let c: Config = serde_json::from_value(cfg.clone()).map_err(|e| failed(e.to_string()))?;
        check_url(&c.url).map_err(failed)?;
        let url = format!("{}{name}", c.url)
            .parse()
            .map_err(|_| failed("bad url".into()))?;
        let mut headers = http::HeaderMap::new();
        let mut key = http::HeaderValue::from_str(&c.key).map_err(|_| failed("bad key".into()))?;
        key.set_sensitive(true);
        headers.insert("x-api-key", key);
        let resp = ctx
            .http()
            .send(HttpRequest {
                method: http::Method::GET,
                url,
                headers,
                body: None,
                timeout: Duration::from_secs(5),
                max_body: 4096,
            })
            .await
            .map_err(|e| failed(e.to_string()))?;
        if resp.status == 429 {
            return Err(LookupError::Rejected { retry_after: None });
        }
        if resp.status != 200 {
            return Err(failed(format!("HTTP {}", resp.status)));
        }
        let reply: Reply = serde_json::from_slice(&resp.body).map_err(|e| failed(e.to_string()))?;
        let verdict = match reply.verdict.as_str() {
            "block" => Verdict::Block {
                score: None,
                reason: "listed".into(),
            },
            "clean" => Verdict::Clean,
            _ => Verdict::Unknown,
        };
        Ok(Answer {
            verdict,
            detail: None,
        })
    }
    fn self_test(&self, _cfg: &Value) -> Option<SelfTest> {
        Some(SelfTest {
            name: "blocked.example".into(),
            expect: Expect::Block,
            cron: "0 * * * *".into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use picket_provider_sdk::secrets::with_placeholders;
    use picket_provider_sdk::testkit::{ManualClock, MockDns, MockHttp, connections};

    #[tokio::test]
    async fn validates_and_looks_up() {
        let cfg = serde_json::json!({"url": "https://api.example/v1/", "key": "${secret:fixture}"});
        validate(&with_placeholders(&cfg).unwrap()).unwrap();
        assert!(validate(&serde_json::json!({})).is_err());
        assert!(with_placeholders(&serde_json::json!({"key":"${secret:}"})).is_err());
        let http = MockHttp::new(|r| {
            let verdict = if r.url.path().ends_with("blocked.example") {
                "block"
            } else {
                "clean"
            };
            Ok(MockHttp::response(
                200,
                &[],
                format!(r#"{{"verdict":"{verdict}"}}"#).as_bytes(),
            ))
        });
        let ctx = LookupCtx::new(
            "fixture",
            connections(http.clone(), MockDns::new(|_, _| unreachable!())),
            ManualClock::new("2026-12-01T00:00:00Z".parse().unwrap()),
            Default::default(),
        );
        let cfg = serde_json::json!({"url": "https://api.example/v1/", "key": "k"});
        let answer = Example.lookup(&ctx, &cfg, "example.test").await.unwrap();
        assert_eq!(answer.verdict, Verdict::Clean);
        let test = Example.self_test(&cfg).unwrap();
        let answer = Example.lookup(&ctx, &cfg, &test.name).await.unwrap();
        assert!(matches!(answer.verdict, Verdict::Block { .. }));
        assert_eq!(http.sent()[0].headers["x-api-key"], "k");
    }

    /// A URL that ends at its host would let the name extend the host and take the key there.
    #[tokio::test]
    async fn the_name_never_reaches_the_host() {
        for url in [
            "https://api.example",
            "https://api.example?q=",
            "http://api.example/",
            "https:///v1/",
        ] {
            let cfg = serde_json::json!({"url": url, "key": "${secret:fixture}"});
            assert!(validate(&with_placeholders(&cfg).unwrap()).is_err(), "{url}");
        }
        let http = MockHttp::new(|_| Ok(MockHttp::response(200, &[], br#"{"verdict":"clean"}"#)));
        let ctx = LookupCtx::new(
            "fixture",
            connections(http.clone(), MockDns::new(|_, _| unreachable!())),
            ManualClock::new("2026-12-01T00:00:00Z".parse().unwrap()),
            Default::default(),
        );
        let cfg = serde_json::json!({"url": "https://api.example", "key": "k"});
        assert!(Example.lookup(&ctx, &cfg, "evil.test").await.is_err());
        assert!(http.sent().is_empty());
        let cfg = serde_json::json!({"url": "https://api.example/v1/", "key": "k"});
        Example.lookup(&ctx, &cfg, "evil.test").await.unwrap();
        assert_eq!(http.sent()[0].url.host_str(), Some("api.example"));
    }
}
