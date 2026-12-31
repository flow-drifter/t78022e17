//! A module that uses all that a check's context has, and gives what it got as its state.

use picket_provider_sdk::Clock;
use picket_provider_sdk::download::store::{Expect, Schedule};
use picket_provider_sdk::download::{
    ChangeTime, CheckError, CheckOutcome, Ctx, DownloadModule, FileCheck, Listing, Normalized, OnRedirect,
    ProviderCheck, Req,
};
use picket_provider_sdk::secrets::redact_resolved;
use serde_json::{Value, json};
use std::time::Duration;

pub struct Module;

fn get(path: &str) -> Result<Req, CheckError> {
    let url = format!("https://lists.example/{path}");
    Ok(Req::get(url.parse().map_err(anyhow::Error::from)?))
}

async fn requests(ctx: &Ctx) -> Result<Value, CheckError> {
    let mut request = get("echo?q=1")?
        .header("x-plain", "p")?
        .credential("x-key", "k-1")?;
    request.request.method = "POST".parse().map_err(anyhow::Error::from)?;
    request.request.body = Some(vec![0, 159, 146, 150].into());
    let resp = ctx.send(request).await?;
    let many: Vec<_> = resp.headers.get_all("x-many").iter().collect();
    let head = format!("{:?} {many:?} {}", resp.status, resp.url);
    let body = ctx.bytes_limited(resp, 100).await?;
    let moved = ctx.send(get("moved")?.on_redirect(OnRedirect::Return)).await?;
    let followed = ctx.send(get("moved")?).await?;
    let big = ctx.send(get("big")?).await?;
    let too_big = ctx.bytes_limited(big, 1000).await.map(|b| b.len());
    // Nobody reads it.
    ctx.send(get("big")?).await?.discard();
    let refused = ctx.http.send(Req::get(
        "http://lists.example/".parse().map_err(anyhow::Error::from)?,
    ));
    Ok(json!({
        "head": head,
        "body": body.to_vec(),
        "moved": [moved.status.as_u16().to_string(), moved.header("location").unwrap_or_default()],
        "followed": format!("{} after {}", followed.url, followed.redirects),
        "too big": format!("{too_big:?}"),
        "refused": refused.await.map(|r| r.status.as_u16()).map_err(|e| format!("{e:?}")),
    }))
}

async fn store(ctx: &Ctx) -> Value {
    let store = ctx.store();
    let first = store.put_secret("token", "t-1", Expect::Absent).await;
    let version = first.clone().unwrap_or_default();
    let again = store.put_secret("token", "t-2", Expect::Absent).await;
    let right = store.put_secret("token", "t-2", Expect::Version(version)).await;
    let schedule = Schedule::repeating(ctx.now, Duration::from_secs(90));
    json!([
        first.is_ok(),
        // The versions are random.
        again.is_err(),
        right.is_ok(),
        store.secret("token").await.map(|s| s.map(|s| s.value)).ok(),
        store.secret("none").await.ok().is_some_and(|s| s.is_none()),
        store.secret_names().await.ok(),
        store.delete_secret("token", Expect::Any).await.ok(),
        store.schedule("renew", schedule).await.ok(),
        format!("{:?}", store.tasks().await),
        store.cancel("renew").await.ok(),
        format!("{:?}", store.put_secret("A name!", "", Expect::Any).await),
    ])
}

#[async_trait::async_trait]
impl DownloadModule for Module {
    fn id(&self) -> &'static str {
        "asking"
    }
    fn config_schema(&self) -> schemars::Schema {
        schemars::json_schema!({"type": "object"})
    }
    fn location(&self, _: &Value) -> String {
        "https://lists.example/".into()
    }
    fn receives_sqs_messages(&self) -> bool {
        true
    }
    fn normalize_config(&self, config: &Value) -> Result<Normalized, String> {
        Ok(Normalized {
            config: config.clone(),
            notice: Some("as it was".into()),
        })
    }

    async fn check(
        &self,
        ctx: &Ctx,
        config: &Value,
        state: Option<&Value>,
        feeds: &[FileCheck],
        select: &[String],
    ) -> Result<ProviderCheck, CheckError> {
        let clock: &std::sync::Arc<dyn Clock> = ctx.clock();
        let mut found = json!({
            "config": config,
            "state": state,
            "feeds": format!("{feeds:?}"),
            "select": select,
            "provider": ctx.provider_id,
            "limit": ctx.max_download,
            "now": format!("{} {:?} {}", ctx.now, ctx.last_ok, clock.now()),
            "synced": clock.synced(),
            // A module does this before it shortens a server's text.
            "without secrets": redact_resolved(&format!("the key {} is wrong", config["key"].as_str().unwrap_or_default())),
            "requests": requests(ctx).await?,
            "store": store(ctx).await,
            "sqs": ctx.sqs_messages().map(|m| {
                let text = |m: &picket_provider_sdk::download::SqsMessage| format!("{m:?} {} {:?}", m.body, m.attributes.values().map(|a| (a.as_str(), a.as_bytes())).collect::<Vec<_>>());
                m.iter().map(text).collect::<Vec<_>>()
            }),
        });
        let new = ctx
            .new_files()
            .filter(|n| (n.wanted)("new.txt") && !(n.wanted)("old.txt"));
        found["new"] = json!(new.map(|n| n.most));

        // A source file, a list made from it on a blocking thread, and a list as it came.
        let source = ctx.download(ctx.send(get("big")?).await?, 1 << 30).await?;
        let mut list = ctx.stage_sync().map_err(anyhow::Error::from)?;
        let from = source.path().to_owned();
        let made = tokio::task::spawn_blocking(move || {
            let text = std::fs::read(from)?;
            for part in text.chunks(7777) {
                list.write(part)?;
            }
            list.finish()
        });
        let made = made
            .await
            .map_err(anyhow::Error::from)?
            .map_err(anyhow::Error::from)?;
        let whole = ctx.stage(ctx.send(get("big")?).await?).await?;
        let over = ctx.download(ctx.send(get("big")?).await?, 10).await;
        found["over"] = json!(over.map(|_| ()).map_err(|e| format!("{e:?}")));
        found["scratch"] = json!([
            ctx.scratch_given(),
            ctx.scratch().await.is_ok(),
            ctx.scratch_given()
        ]);
        found["waited"] = json!(ctx.waiting(async { 5 }).await);

        ctx.listing_incomplete("the walk stopped");
        ctx.note_cooldown(ctx.now + Duration::from_secs(60));
        found["paused"] = json!(format!("{:?}", ctx.cooldown()));
        let after = ctx.send(get("never")?).await;
        found["after"] = json!(after.map(|_| ()).map_err(|e| format!("{e:?}")));
        let changed = |file, times| CheckOutcome::Changed {
            updated_at: ctx.now,
            version: "v".into(),
            state: json!({"n": 1.5}),
            change_times: times,
            file,
            bytes: 7,
            method: "range",
        };
        let times = vec![
            ChangeTime::Exact(ctx.now),
            ChangeTime::Interval {
                lo: ctx.now - Duration::from_secs(5),
                hi: ctx.now,
            },
        ];
        Ok(ProviderCheck {
            state: found,
            files: vec![
                ("made".into(), Ok(changed(made, times.clone()))),
                ("whole".into(), Ok(changed(whole, vec![]))),
                (
                    "same".into(),
                    Ok(CheckOutcome::Unchanged {
                        state: Some(json!([1])),
                        observed: times,
                        bytes: 3,
                        method: "conditional",
                    }),
                ),
                (
                    "null".into(),
                    Ok(CheckOutcome::Unchanged {
                        state: Some(Value::Null),
                        observed: vec![],
                        bytes: 0,
                        method: "conditional",
                    }),
                ),
                ("gone".into(), Err(CheckError::Missing)),
                (
                    "bad".into(),
                    Err(anyhow::anyhow!("inner").context("outer").into()),
                ),
                (
                    "route".into(),
                    Err(CheckError::RouteUnavailable("no route".into())),
                ),
            ],
            listing: Some(Listing {
                files: vec!["made".into(), "whole".into()],
                whole: true,
                adds: true,
            }),
            forget_listing: true,
            state_after_edit: Some(json!({"at": "once"})),
        })
    }

    async fn history(&self, ctx: &Ctx, config: &Value, file: &str) -> anyhow::Result<Vec<ChangeTime>> {
        if config["fail"] == true {
            return Err(CheckError::RateLimited { until: ctx.now }.into());
        }
        anyhow::ensure!(file == "made", "no history of {file}");
        Ok(vec![ChangeTime::Exact(ctx.now)])
    }

    async fn maintain(&self, ctx: &Ctx, _: &Value, task: &str) -> anyhow::Result<()> {
        ctx.store().put_secret("renewed", task, Expect::Any).await?;
        anyhow::ensure!(task == "renew", "no task {task}");
        Ok(())
    }
}
