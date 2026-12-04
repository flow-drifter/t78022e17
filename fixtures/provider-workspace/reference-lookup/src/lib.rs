#![forbid(unsafe_code)]
use picket_lookup::{Answer, LookupCtx, LookupError, LookupModule, Registry, Verdict};
use serde_json::Value;
use std::sync::Arc;

pub struct Example;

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

pub fn register(reg: &mut Registry) -> Result<(), String> {
    reg.register(
        "example_lookup",
        Arc::new(|| Arc::new(Example)),
        Arc::new(|cfg| {
            cfg["key"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(|_| ())
                .ok_or_else(|| "key is required".to_owned())
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use picket_lookup::testkit::{MockDns, MockHttp, connections};
    #[tokio::test]
    async fn validates_before_building_and_executes() {
        let mut registry = Registry::empty();
        register(&mut registry).unwrap();
        assert!(register(&mut registry).is_err());
        let cfg = serde_json::json!({"key":"${secret:fixture}"});
        registry.validate_config("example_lookup", &cfg).unwrap();
        assert!(
            registry
                .validate_config("example_lookup", &serde_json::json!({}))
                .is_err()
        );
        assert!(
            registry
                .validate_config("example_lookup", &serde_json::json!({"key":"${secret:}"}))
                .is_err()
        );
        assert!(!registry.is_live("example_lookup"));
        let ctx = LookupCtx::new(
            "fixture",
            connections(
                MockHttp::new(|_| unreachable!()),
                MockDns::new(|_, _| unreachable!()),
            ),
            Arc::new(picket_lookup::SystemClock),
            Default::default(),
        );
        let answer = registry
            .get("example_lookup")
            .unwrap()
            .lookup(&ctx, &cfg, "example.test")
            .await
            .unwrap();
        assert_eq!(answer.verdict, Verdict::Unknown);
    }
}
