//! `lookup` and `selftest`: a lookup module's calls as core makes them (the provider's config
//! checked and its secrets resolved, core's HTTP and DNS server clients on the provider's route),
//! each answer printed. Nothing is kept: lookups have no list and no first-seen date.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use picket_core::lookups::clients::CoreHttp;
use picket_download::process::Program;
use picket_download::process::lookups::LookupProgram;
use picket_lookup::plugin;
use picket_provider_sdk::SystemClock;
use picket_provider_sdk::lookup::{
    Answer, Connections, Expect, LookupCtx, LookupError, LookupModule, Verdict,
};
use picket_provider_sdk::secrets::with_placeholders;
use serde_json::Value;

use crate::config::{Prepared, RunConfig};
use crate::download::error_text;
use crate::{Runner, say};

/// A lookup provider ready to call.
struct Provider {
    module: Arc<dyn LookupModule>,
    config: Value,
    /// The same with placeholders for its secrets.
    asked: Value,
    ctx: LookupCtx,
}

/// A plugin's program: its process stays while the provider is there.
struct Plugin {
    program: Program,
    process: LookupProgram,
}

#[async_trait::async_trait]
impl plugin::Runner for Plugin {
    async fn describe(&self, config: &Value) -> Result<plugin::ConfigDescription, plugin::Declined> {
        self.program.describe_settings(config).await
    }
    async fn lookup(
        &self,
        ctx: &LookupCtx,
        config: &Value,
        names: &[&str],
        batch: bool,
    ) -> Result<BTreeMap<String, Answer>, LookupError> {
        let r = self.process.lookup(ctx, config, names, batch).await;
        r.map_err(|e| match (&e, self.process.end_of_log(&e.to_string())) {
            (LookupError::Failed(why), Some(log)) => LookupError::Failed(anyhow!("{why}{log}")),
            _ => e,
        })
    }
}

/// The plugin in the file `path`, ready to work with `config`.
async fn load(path: &str, config: &Value) -> Result<Arc<plugin::Plugin>> {
    let program = Program::new(path);
    let described = program.describe_lookup_module().await;
    let described = described.map_err(|e| anyhow!("{path}: {e}"))?;
    let process = LookupProgram::new(program.clone());
    let runner = Arc::new(Plugin { program, process });
    let plugin = plugin::Plugin::new(path.to_owned(), described.module, [], Ok(runner));
    plugin.describe(&with_placeholders(config)?).await;
    Ok(Arc::new(plugin))
}

impl Provider {
    async fn new(runner: &Runner, module: &str, config: &Path, out: &mut (dyn Write + Send)) -> Result<Self> {
        let lookups = &runner.modules.lookups;
        let cfg = RunConfig::load(config)?;
        // No module's id has a slash.
        let m = if module.contains('/') {
            let plugin = tokio::select! {
                m = load(module, &cfg.config) => m?,
                () = runner.shutdown.cancelled() => bail!("stopped"),
            };
            plugin
                .validate(&with_placeholders(&cfg.config)?)
                .map_err(|e| anyhow!("config: {e}"))?;
            plugin
        } else {
            let m = lookups.get(module);
            let m =
                m.ok_or_else(|| anyhow!("{module:?} is not a lookup module ({})", lookups.ids().join(", ")))?;
            // Checked as core does on save, with the references in place.
            lookups
                .validate_config(module, &cfg.config)
                .map_err(|e| anyhow!("config: {e}"))?;
            m
        };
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
            asked: with_placeholders(&cfg.config)?,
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
    let p = Provider::new(runner, module, config, out).await?;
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
    let p = Provider::new(runner, module, config, out).await?;
    let test = p
        .module
        .self_test(&p.asked)
        .ok_or_else(|| anyhow!("module {module} has no self-test for this config"))?;
    let expect = match test.expect {
        Expect::Block => "block",
        Expect::Clean => "clean",
    };
    let (r, took) = p.call(&test.name, timeout).await;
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
