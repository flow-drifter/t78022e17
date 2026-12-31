#![forbid(unsafe_code)]
use std::time::Duration;

use picket_provider_sdk::http::Request;
use picket_provider_sdk::lookup::{
    Answer, Expect, HttpRequest, LookupCtx, LookupError, LookupModule, SelfTest, Verdict,
};
use serde_json::Value;

/// A provider answering `GET <url><name>` with `{"verdict": "block" | "clean" | "unknown"}`,
/// authenticated by an `x-api-key` header.
#[derive(Default)]
pub struct Example;

#[derive(serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Config {
    /// The API's `https://` URL with a path (`https://api.example/v1/`); the name is appended.
    url: String,
    /// The API key, as a `${secret:name}` reference.
    #[schemars(extend("format" = "password"))]
    key: String,
}

#[derive(serde::Deserialize)]
struct Reply {
    verdict: String,
}

/// An `https://` URL with a host and a path right after it: the name appended
/// to it lands in the path and can't extend or replace the host the API key is sent to
/// (`https://api.example` followed by `evil.test` would be `https://api.exampleevil.test`).
/// Whitespace, control characters and `\` are refused, as URL parsers differ on them (one drops
/// a newline, another refuses it).
fn check_url(url: &str) -> Result<(), String> {
    let bad = || "url must be https:// with a host and a path, such as https://api.example/v1/".to_string();
    if url
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return Err(bad());
    }
    let uri: http::Uri = url.parse().map_err(|_| bad())?;
    let authority = uri
        .authority()
        .filter(|a| uri.scheme_str() == Some("https") && !a.host().is_empty() && !a.as_str().contains('@'))
        .ok_or_else(bad)?;
    let rest = url
        .strip_prefix("https://")
        .and_then(|r| r.strip_prefix(authority.as_str()))
        .ok_or_else(bad)?;
    if !rest.starts_with('/') {
        return Err(bad());
    }
    Ok(())
}

/// `s` parsed as the same type as `like`: the configured URL parsed as the request's is, so both
/// hosts are compared in one canonical form (`[2001:0db8::1]` and `[2001:db8::1]` are one host).
fn parsed_like<T: std::str::FromStr>(_like: &T, s: &str) -> Option<T> {
    s.parse().ok()
}

#[async_trait::async_trait]
impl LookupModule for Example {
    fn id(&self) -> &'static str {
        "example_lookup"
    }
    fn display_name(&self) -> Option<&str> {
        Some("Example lookup")
    }
    fn config_schema(&self) -> schemars::Schema {
        picket_provider_sdk::schema_of::<Config>()
    }
    fn validate(&self, cfg: &Value) -> Result<(), String> {
        let c: Config = serde_json::from_value(cfg.clone()).map_err(|e| e.to_string())?;
        check_url(&c.url)?;
        if c.key.is_empty() {
            return Err("key is required".into());
        }
        Ok(())
    }
    async fn lookup(&self, ctx: &LookupCtx, cfg: &Value, name: &str) -> Result<Answer, LookupError> {
        let failed = |e: String| LookupError::Failed(anyhow::anyhow!(e));
        let c: Config = serde_json::from_value(cfg.clone()).map_err(|e| failed(e.to_string()))?;
        check_url(&c.url).map_err(failed)?;
        let url = format!("{}{name}", c.url)
            .parse()
            .map_err(|_| failed("bad url".into()))?;
        let request = Request::new(http::Method::GET, url)
            .credential("x-api-key", &c.key)
            .map_err(|e| failed(e.to_string()))?;
        let req = HttpRequest {
            request,
            timeout: Duration::from_secs(5),
            max_body: 4096,
        };
        // The key goes only to the configured host, whatever the name holds.
        let base = parsed_like(&req.url, &c.url).ok_or_else(|| failed("bad url".into()))?;
        if req.url.scheme() != "https" || req.url.host() != base.host() {
            return Err(failed("the name would change the url's host".into()));
        }
        let resp = ctx.http().send(req).await.map_err(|e| failed(e.to_string()))?;
        if resp.status == 429 {
            return Err(LookupError::Rejected { retry_after: None });
        }
        if resp.status != 200 {
            return Err(failed(format!("HTTP {}", resp.status.as_u16())));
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
        Example.validate(&with_placeholders(&cfg).unwrap()).unwrap();
        assert!(Example.validate(&serde_json::json!({})).is_err());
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
        assert_eq!(http.sent()[0].headers[0].name, "x-api-key");
        assert_eq!(http.sent()[0].headers[0].value, "k");
    }

    /// A URL that ends at its host would let the name extend the host and take the key there.
    #[tokio::test]
    async fn the_name_never_reaches_the_host() {
        for url in [
            "https://api.example",
            "https://api.example?q=",
            "http://api.example/",
            "https:///v1/",
            "https://\n/",
            "https://\t/v1/",
            "https://api.example\n/v1/",
            "https://?/",
            "https://@/",
            "https://user@evil.test/",
            "https://api.example\\@evil.test/",
        ] {
            let cfg = serde_json::json!({"url": url, "key": "${secret:fixture}"});
            assert!(
                Example.validate(&with_placeholders(&cfg).unwrap()).is_err(),
                "{url}"
            );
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
        // The host is compared as the URL parser normalises it.
        let cfg = serde_json::json!({"url": "https://API.example/v1/", "key": "k"});
        Example.lookup(&ctx, &cfg, "fine.test").await.unwrap();
        assert_eq!(http.sent()[1].url.host_str(), Some("api.example"));
        let cfg = serde_json::json!({"url": "https://[2001:0db8::1]/v1/", "key": "k"});
        Example.lookup(&ctx, &cfg, "fine.test").await.unwrap();
        assert_eq!(http.sent()[2].url.host_str(), Some("[2001:db8::1]"));
    }
}
