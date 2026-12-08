#![forbid(unsafe_code)]
use picket_provider_sdk::lookup::{Answer, LookupCtx, LookupError, LookupModule, Verdict};
use serde_json::Value;

pub struct Example;

/// Checks a stored config, its secrets replaced by placeholders: what the host runs on save.
pub fn validate(cfg: &Value) -> Result<(), String> {
    cfg["key"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(|_| ())
        .ok_or_else(|| "key is required".to_owned())
}

#[async_trait::async_trait]
impl LookupModule for Example {
    fn id(&self) -> &'static str {
        "example_lookup"
    }
    fn config_schema(&self) -> schemars::Schema {
        schemars::schema_for!(std::collections::BTreeMap<String,String>)
    }
    async fn lookup(&self, _: &LookupCtx, _: &Value, _: &str) -> Result<Answer, LookupError> {
        Ok(Answer {
            verdict: Verdict::Unknown,
            detail: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use picket_provider_sdk::secrets::with_placeholders;
    use picket_provider_sdk::testkit::{ManualClock, MockDns, MockHttp, connections};

    #[tokio::test]
    async fn validates_and_executes() {
        let cfg = serde_json::json!({"key":"${secret:fixture}"});
        validate(&with_placeholders(&cfg).unwrap()).unwrap();
        assert!(validate(&serde_json::json!({})).is_err());
        assert!(with_placeholders(&serde_json::json!({"key":"${secret:}"})).is_err());
        let ctx = LookupCtx::new(
            "fixture",
            connections(
                MockHttp::new(|_| unreachable!()),
                MockDns::new(|_, _| unreachable!()),
            ),
            ManualClock::new("2026-12-01T00:00:00Z".parse().unwrap()),
            Default::default(),
        );
        let answer = Example.lookup(&ctx, &cfg, "example.test").await.unwrap();
        assert_eq!(answer.verdict, Verdict::Unknown);
    }
}
