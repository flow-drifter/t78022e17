//! [`Job::Lookups`](super::Job::Lookups): the program stays and answers lookups, several at once.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::FutureExt;
use serde_json::Value;
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::task::AbortHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::messages::{LookupHead, Lookups, Outcome, Question, Request, ToHost};
use super::{Host, end, lock};
use crate::Clock;
use crate::download::Req;
use crate::lookup::{
    Answer, Connections, DnsClientError, DnsServer, DnsServerClient, HttpClient, HttpError, HttpRequest,
    HttpResponse, LookupCtx, LookupError, LookupModule,
};
use crate::secrets::remember_values;
use crate::time::Timestamp;

/// A module that blocks one of these threads leaves the others for the sign of life.
pub(super) const WORKERS: usize = 4;

/// A lookup provider as the module knows it.
struct Provider {
    ctx: Arc<LookupCtx>,
    gone: CancellationToken,
    config: Arc<Value>,
}

/// Does what the host says, for as long as the host is there.
pub(super) async fn serve(
    module: &Arc<dyn LookupModule>,
    host: &Arc<Host>,
    mut told: UnboundedReceiver<Lookups>,
) -> Outcome {
    let mut providers: HashMap<u64, Provider> = HashMap::new();
    let calls: Arc<std::sync::Mutex<HashMap<u64, AbortHandle>>> = Arc::default();
    while let Some(message) = told.recv().await {
        match message {
            Lookups::Provider {
                provider,
                name,
                config,
                secrets,
            } => {
                remember_values(&secrets);
                let config = Arc::new(config);
                match providers.get_mut(&provider) {
                    Some(known) => known.config = config,
                    None => {
                        let client = Arc::new(Client {
                            host: host.clone(),
                            provider,
                        });
                        let connections = Connections {
                            http: client.clone(),
                            dns: client.clone(),
                        };
                        let gone = CancellationToken::new();
                        let ctx = Arc::new(LookupCtx::new(&name, connections, client, gone.clone()));
                        providers.insert(provider, Provider { ctx, gone, config });
                    }
                }
            }
            Lookups::Forget { provider } => {
                if let Some(known) = providers.remove(&provider) {
                    known.gone.cancel();
                }
            }
            Lookups::Call {
                call,
                provider,
                names,
                batch,
                left,
            } => {
                let Some(known) = providers.get(&provider) else {
                    end("a lookup for a provider that the host didn't name")
                };
                let deadline = left.and_then(|left| Instant::now().checked_add(left));
                let ctx = known.ctx.for_call(deadline);
                let (module, config, host, calls_done) =
                    (module.clone(), known.config.clone(), host.clone(), calls.clone());
                // Under the lock, so that a call can't end before it is known.
                let mut calls = lock(&calls);
                let task = tokio::spawn(async move {
                    let looked_up = answers(module.as_ref(), &ctx, &config, names, batch);
                    // As when the module is linked: a panic fails this call alone.
                    let answers = std::panic::AssertUnwindSafe(looked_up)
                        .catch_unwind()
                        .await
                        .unwrap_or_else(|_| {
                            Err(LookupError::Other(anyhow::anyhow!("the lookup module panicked")))
                        });
                    lock(&calls_done).remove(&call);
                    host.write(&ToHost::Found { call, answers }, &[]);
                });
                calls.insert(call, task.abort_handle());
            }
            Lookups::Cancel { call } => {
                if let Some(task) = lock(&calls).remove(&call) {
                    task.abort();
                }
            }
            // By a task of its own: one of the threads has to be free for it.
            Lookups::Ping => {
                let host = host.clone();
                tokio::spawn(async move { host.write(&ToHost::Alive, &[]) });
            }
        }
    }
    end("the host doesn't say anything any more")
}

async fn answers(
    module: &dyn LookupModule,
    ctx: &LookupCtx,
    config: &Value,
    names: Vec<String>,
    batch: bool,
) -> Result<Vec<(String, Answer)>, LookupError> {
    if batch {
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let answers = module.lookup_batch(ctx, config, &names).await?;
        return Ok(answers.into_iter().collect());
    }
    let mut answers = Vec::with_capacity(1);
    for name in names {
        let answer = module.lookup(ctx, config, &name).await?;
        answers.push((name, answer));
    }
    Ok(answers)
}

/// The host's clients for one lookup provider.
struct Client {
    host: Arc<Host>,
    provider: u64,
}

#[async_trait::async_trait]
impl HttpClient for Client {
    async fn send(&self, req: HttpRequest) -> Result<HttpResponse, HttpError> {
        let (request, body) = Request::of(Req::from(req.request));
        let question = Question::LookupHttp {
            provider: self.provider,
            request,
            timeout: req.timeout,
            max_body: req.max_body,
        };
        let (_open, answer) = self.host.open(question, &body);
        let (head, body): (Result<LookupHead, HttpError>, Bytes) = answer.get().await;
        let resp = head?.with_body(body);
        Ok(resp.unwrap_or_else(|| end("an answer that isn't a response")))
    }
}

#[async_trait::async_trait]
impl DnsServerClient for Client {
    async fn query(
        &self,
        server: &DnsServer,
        query: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, DnsClientError> {
        let question = Question::Dns {
            provider: self.provider,
            server: server.clone(),
            timeout,
        };
        let (_open, answer) = self.host.open(question, query);
        let (done, answer): (Result<(), DnsClientError>, Bytes) = answer.get().await;
        done.map(|()| answer.to_vec())
    }
}

impl Clock for Client {
    fn now(&self) -> Timestamp {
        self.host.now()
    }
    fn synced(&self) -> bool {
        self.host.synced()
    }
}
