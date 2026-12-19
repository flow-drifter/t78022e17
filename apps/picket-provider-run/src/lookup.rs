//! `lookup` and `selftest`: a lookup module's calls as core makes them (the provider's config
//! checked and its secrets resolved, core's HTTP and DNS server clients on the provider's route),
//! each answer printed. Nothing is kept: lookups have no list and no first-seen date.

use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use picket_core::lookups::clients::CoreHttp;
use picket_provider_sdk::SystemClock;
use picket_provider_sdk::lookup::{
    Answer, Connections, Expect, LookupCtx, LookupError, LookupModule, Verdict,
};
use serde_json::Value;

use crate::config::{Prepared, RunConfig};
use crate::download::error_text;
use crate::{Runner, say};

/// A lookup provider ready to call.
struct Provider {
    module: Arc<dyn LookupModule>,
    config: Value,
    ctx: LookupCtx,
}

impl Provider {
    fn new(runner: &Runner, module: &str, config: &Path, out: &mut (dyn Write + Send)) -> Result<Self> {
        let lookups = &runner.modules.lookups;
        let m = lookups.get(module).ok_or_else(|| {
            anyhow!(
                "{module:?} is not a lookup module ({})",
                lookups.ids().collect::<Vec<_>>().join(", ")
            )
        })?;
        let cfg = RunConfig::load(config)?;
        // Checked as core does on save, with the references in place.
        lookups
            .validate_config(module, &cfg.config)
            .map_err(|e| anyhow!("config: {e}"))?;
        let mut prepared = Prepared::new(&cfg, &cfg.config, &runner.http, &runner.env)?;
        // Core's lookup clients follow no redirect (providers.md §4).
        prepared.http.max_redirects = 0;
        let http = CoreHttp::new(&prepared.http).context("cannot build the HTTP client")?;
        say(out, format_args!("route: {}", prepared.route))?;
        let ctx = LookupCtx::new(
            cfg.provider.as_deref().unwrap_or(m.id()),
            Connections {
                http: Arc::new(http),
                dns: prepared.dns_client(),
            },
            Arc::new(SystemClock),
            runner.shutdown.child_token(),
        );
        Ok(Self {
            module: m,
            config: prepared.config,
            ctx,
        })
    }

    /// One call for `name`, within `timeout`, and how long it took.
    async fn call(&self, name: &str, timeout: Duration) -> (Result<Answer, String>, Duration) {
        let started = tokio::time::Instant::now();
        let Some(name) = picket_provider_sdk::lookup::check_name(name) else {
            return (Err("not a domain name".into()), Duration::ZERO);
        };
        let ctx = self.ctx.with_deadline(started + timeout);
        let call = tokio::time::timeout(timeout, self.module.lookup(&ctx, &self.config, &name));
        let r = tokio::select! {
            () = self.ctx.cancelled().cancelled() => Err("stopped".to_owned()),
            r = call => match r {
                Err(_) => Err(format!("timed out after {} ms", timeout.as_millis())),
                Ok(Err(e)) => Err(lookup_error(&e)),
                Ok(Ok(a)) => Ok(a),
            },
        };
        (r, started.elapsed())
    }
}

fn lookup_error(e: &LookupError) -> String {
    let kind = match e {
        LookupError::Rejected { .. } => "rejected",
        LookupError::Refused { .. } => "refused",
        LookupError::InvalidCredentials(_) => "invalid credentials",
        LookupError::RouteUnavailable(_) => "route unavailable",
        LookupError::Failed(_) => "failed",
        LookupError::Other(_) => "error",
    };
    format!("{kind}: {}", error_text(e))
}

fn verdict_text(a: &Answer) -> String {
    let v = match &a.verdict {
        Verdict::Block { score, reason } => {
            let score = score.map(|s| format!(", score {s}")).unwrap_or_default();
            format!("block ({}{score})", error_text(reason))
        }
        Verdict::Clean => "clean".into(),
        Verdict::Unknown => "unknown".into(),
    };
    match &a.detail {
        Some(d) => format!("{v}, detail {}", error_text(d)),
        None => v,
    }
}

/// `lookup`: one call per name. An error for any name fails the command (after all are tried).
pub async fn lookup(
    runner: &Runner,
    module: &str,
    config: &Path,
    names: &[String],
    timeout: Duration,
    out: &mut (dyn Write + Send),
) -> Result<()> {
    let p = Provider::new(runner, module, config, out)?;
    let mut failed = 0;
    for name in names {
        let (r, took) = p.call(name, timeout).await;
        if p.ctx.cancelled().is_cancelled() {
            bail!("stopped");
        }
        let ms = took.as_millis();
        match r {
            Ok(a) => say(out, format_args!("{name}: {} in {ms} ms", verdict_text(&a)))?,
            Err(e) => {
                failed += 1;
                say(out, format_args!("{name}: {e} in {ms} ms"))?;
            }
        }
    }
    if failed > 0 {
        bail!("{failed} of {} lookups failed", names.len());
    }
    Ok(())
}

/// `selftest`: the module's self-test once; a wrong verdict or a failed call fails the command.
pub async fn selftest(
    runner: &Runner,
    module: &str,
    config: &Path,
    timeout: Duration,
    out: &mut (dyn Write + Send),
) -> Result<()> {
    let p = Provider::new(runner, module, config, out)?;
    let test = p
        .module
        .self_test(&p.config)
        .ok_or_else(|| anyhow!("module {module} has no self-test for this config"))?;
    let expect = match test.expect {
        Expect::Block => "block",
        Expect::Clean => "clean",
    };
    let (r, took) = p.call(&test.name, timeout).await;
    // A self-test name may come from a secret.
    let shown = error_text(&test.name);
    let ms = took.as_millis();
    let a = match r {
        Ok(a) => a,
        Err(e) => {
            say(out, format_args!("self-test {shown}: {e} in {ms} ms"))?;
            bail!("the self-test failed");
        }
    };
    let pass = matches!(
        (test.expect, &a.verdict),
        (Expect::Block, Verdict::Block { .. }) | (Expect::Clean, Verdict::Clean)
    );
    say(
        out,
        format_args!(
            "self-test {}: expected {expect}, got {} in {ms} ms: {}",
            shown,
            verdict_text(&a),
            if pass { "pass" } else { "fail" }
        ),
    )?;
    if !pass {
        bail!("the self-test failed");
    }
    Ok(())
}
