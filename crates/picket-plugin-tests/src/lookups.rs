//! A lookup module that does what the name says.

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use picket_provider_sdk::http::Request;
use picket_provider_sdk::lookup::{
    Answer, Expect, HttpRequest, LookupCtx, LookupError, LookupModule, SelfTest, Verdict,
};
use serde_json::{Value, json};

/// Its number is its version ([`crate::versions`] has the same for a download module):
///
/// - From version 2 on, `part` has the default "new" instead of "old".
/// - Version 3 refuses that default for a provider with `"strict": true`.
/// - Version 4 takes no provider with `"strict": true` at all.
/// - Version 5 marks `part` as a secret.
pub struct Module {
    pub number: u32,
    pub id: &'static str,
}

/// The lookups that a provider had, in the state that the module keeps for it.
#[derive(Default)]
struct Count(AtomicU32);

#[async_trait::async_trait]
impl LookupModule for Module {
    fn id(&self) -> &'static str {
        self.id
    }
    fn config_schema(&self) -> schemars::Schema {
        eprintln!("describes its module");
        let format = if self.number == 5 { "password" } else { "text" };
        let part = if self.number < 2 { "old" } else { "new" };
        schemars::json_schema!({
            "type": "object",
            "properties": {
                "part": {"type": "string", "default": part, "format": format},
                "strict": {"type": "boolean"},
                "test": {"type": "string"}
            }
        })
    }
    fn validate(&self, config: &Value) -> Result<(), String> {
        eprintln!("looks at the settings");
        if config["strict"] == true && (self.number == 4 || self.number == 3 && config["part"] == "new") {
            return Err(format!("version {} doesn't take this", self.number));
        }
        Ok(())
    }
    /// The name in `test`.
    fn self_test(&self, config: &Value) -> Option<SelfTest> {
        Some(SelfTest {
            name: config["test"].as_str()?.to_owned(),
            expect: Expect::Block,
            cron: "0 0 1 1 *".into(),
        })
    }

    async fn lookup(&self, ctx: &LookupCtx, config: &Value, name: &str) -> Result<Answer, LookupError> {
        let count = ctx.state::<Count>().0.fetch_add(1, Ordering::Relaxed);
        match name {
            "panic.test" => panic!("a panic in the lookup"),
            "exit.test" => std::process::exit(3),
            "hang.test" => std::future::pending::<()>().await,
            // One thread of the runtime.
            "blocks-one.test" => std::thread::sleep(Duration::from_secs(600)), // NOSONAR: blocking is the fault
            // All of them.
            "blocks-all.test" => {
                for _ in 0..16 {
                    tokio::spawn(async { std::thread::sleep(Duration::from_secs(600)) }); // NOSONAR: as above
                }
                std::thread::sleep(Duration::from_secs(600)); // NOSONAR: as above
            }
            "no-key.test" => return Err(LookupError::InvalidCredentials(anyhow::anyhow!("no key"))),
            "too-many.test" => {
                return Err(LookupError::Rejected {
                    retry_after: Some(Duration::from_secs(3600)),
                });
            }
            // Its answer comes when the test's client answers.
            held if held.starts_with("held") => {
                let url = format!("https://api.example/{held}");
                let url = url
                    .parse()
                    .map_err(|_| LookupError::Other(anyhow::anyhow!("a URL")))?;
                let request = HttpRequest {
                    request: Request::new(
                        "GET"
                            .parse()
                            .map_err(|_| LookupError::Other(anyhow::anyhow!("a method")))?,
                        url,
                    ),
                    timeout: Duration::from_secs(600),
                    max_body: 100,
                };
                let resp = ctx.http().send(request).await;
                resp.map_err(|e| LookupError::Failed(e.into()))?;
            }
            _ => {}
        }
        eprintln!("asked about {name}");
        let block = Verdict::Block {
            score: Some(0.5),
            reason: name.to_owned(),
        };
        Ok(Answer {
            verdict: if name == "clean.test" {
                Verdict::Clean
            } else {
                block
            },
            detail: Some(json!({
                "count": count,
                "pid": std::process::id(),
                "config": config,
                "provider": ctx.provider_id(),
            })),
        })
    }
}
