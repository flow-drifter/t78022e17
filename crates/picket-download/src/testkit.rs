//! The host client against the SDK's test server (feature `testkit`): options that trust its CA
//! and send its host names to it, so a test drives the real transport with real URLs; the loopback
//! mTLS relay (#327); and shared test download modules.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use picket_provider_sdk::download::{
    CheckError, CheckOutcome, Ctx, DownloadModule, FeedFormat, FileCheck, Normalized, ProviderCheck,
    SqsDelivery,
};
use picket_provider_sdk::testkit::TestServer;
use serde_json::{Value, json};
use tokio::sync::oneshot;

use crate::client::HttpOptions;

pub use picket_proxy::testkit::TestRelay;

/// Client options that trust `srv`'s test CA and send its host names to it.
pub fn http_options(srv: &TestServer) -> HttpOptions {
    HttpOptions {
        extra_roots: vec![srv.root_der.clone()],
        resolve: srv.hosts().iter().map(|h| (h.clone(), srv.addr)).collect(),
        ..HttpOptions::default()
    }
}

/// Shared state observed and controlled by [`SqsPayloadTestModule`] in Core and provider-run
/// integration tests.
#[derive(Default)]
pub struct SqsPayloadTestState {
    pub seen: Mutex<Vec<Option<SqsDelivery>>>,
    pub fail_once: AtomicBool,
    pub hold_next: Mutex<Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>>,
    pub version: Mutex<u32>,
}

/// Test download module opting into [`DownloadModule::receives_sqs_messages`] that records each
/// delivered [`SqsDelivery`], updates only the groups named by complete SQS batches (or all files
/// on full checks), and supports pausing or failing one file on demand.
pub struct SqsPayloadTestModule {
    id: &'static str,
    shared: Arc<SqsPayloadTestState>,
}

impl SqsPayloadTestModule {
    pub fn new(id: &'static str, shared: Arc<SqsPayloadTestState>) -> Self {
        Self { id, shared }
    }
}

#[async_trait::async_trait]
impl DownloadModule for SqsPayloadTestModule {
    fn id(&self) -> &'static str {
        self.id
    }

    fn config_schema(&self) -> schemars::Schema {
        schemars::json_schema!({"type": "object"})
    }

    fn location(&self, cfg: &Value) -> String {
        cfg.get("location")
            .and_then(Value::as_str)
            .unwrap_or("https://lists.example/folders")
            .to_owned()
    }

    fn receives_sqs_messages(&self) -> bool {
        true
    }

    fn default_files(&self) -> Vec<(String, Value)> {
        vec![
            ("group-a.txt".into(), json!({"format": "plain"})),
            ("group-b.txt".into(), json!({"format": "plain"})),
        ]
    }

    fn formats(&self) -> &'static [FeedFormat] {
        &[FeedFormat::Plain]
    }

    fn normalize_config(&self, cfg: &Value) -> Result<Normalized, String> {
        Ok(Normalized {
            config: cfg.clone(),
            notice: None,
        })
    }

    async fn check(
        &self,
        ctx: &Ctx,
        _cfg: &Value,
        _state: Option<&Value>,
        feeds: &[FileCheck],
        _select: &[String],
    ) -> Result<ProviderCheck, CheckError> {
        let delivery = ctx.sqs().cloned();
        self.shared
            .seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(delivery.clone());
        let gate = self
            .shared
            .hold_next
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some((entered, release)) = gate {
            entered.send(()).ok();
            tokio::select! {
                _ = release => {}
                () = ctx.cancel.cancelled() => {
                    return Err(CheckError::Failed(anyhow::anyhow!("cancelled")));
                }
            }
        }
        let fail = self.shared.fail_once.swap(false, Ordering::AcqRel);
        let ver = {
            let mut g = self
                .shared
                .version
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *g += 1;
            *g
        };
        let groups: Option<HashSet<String>> =
            delivery
                .as_ref()
                .and_then(SqsDelivery::complete_messages)
                .map(|msgs| {
                    msgs.iter()
                        .filter_map(|m| {
                            m.json()
                                .ok()
                                .and_then(|v| v.get("group").and_then(Value::as_str).map(str::to_owned))
                        })
                        .collect()
                });

        let mut files = Vec::with_capacity(feeds.len());
        for fc in feeds {
            if fail && fc.file == "group-a.txt" {
                files.push((
                    fc.file.clone(),
                    Err(CheckError::Failed(anyhow::anyhow!("simulated partial failure"))),
                ));
                continue;
            }
            let should_update = match &groups {
                None => true,
                Some(set) => set.contains(fc.file.trim_end_matches(".txt")),
            };
            if should_update || fc.last.is_none() {
                let mut w = ctx.stage_file().await?;
                w.write(format!("v{ver}.{}.example\n", fc.file.trim_end_matches(".txt")).as_bytes())
                    .await?;
                let staged = w.finish().await?;
                let bytes = staged.size();
                files.push((
                    fc.file.clone(),
                    Ok(CheckOutcome::Changed {
                        updated_at: ctx.now,
                        version: format!("v{ver}"),
                        state: json!({"v": ver}),
                        change_times: vec![],
                        file: staged,
                        bytes,
                        method: "full",
                    }),
                ));
            } else {
                files.push((
                    fc.file.clone(),
                    Ok(CheckOutcome::Unchanged {
                        state: None,
                        observed: vec![],
                        bytes: 0,
                        method: "conditional",
                    }),
                ));
            }
        }
        Ok(ProviderCheck {
            state: json!({"v": ver}),
            files,
            listing: None,
        })
    }
}
