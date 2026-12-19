//! `check` and `collect`: a download module's check as core runs it (the provider's config
//! normalized and its secrets resolved, the HTTP client on the provider's route, the staging
//! directory and size cap), once, or on a schedule with every line recorded in SQLite.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use jiff::Timestamp;
use picket_download::client::Http;
use picket_download::{
    CheckError, CheckOutcome, Ctx, DownloadModule, FeedFormat, FileCheck, LastRun, ProviderCheck,
};
use picket_provider_sdk::secrets::redact_resolved;
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use crate::config::{FileSpec, Prepared, RunConfig};
use crate::db;
use crate::store::RunStore;
use crate::{Runner, say};

/// A download provider ready to check: the module, its stored config (references in place), the
/// files and their formats, and what the run gives it.
struct Provider {
    module: Arc<dyn DownloadModule>,
    id: String,
    stored: Value,
    files: Vec<(String, FeedFormat)>,
    prepared: Prepared,
    http: Arc<Http>,
    max_download: u64,
}

impl Provider {
    fn new(runner: &Runner, module: &str, config: &Path) -> Result<Self> {
        let m = runner
            .modules
            .downloads
            .get(module)
            .ok_or_else(|| anyhow!("{module:?} is not a download module ({})", ids(runner)))?;
        let cfg = RunConfig::load(config)?;
        // Checked and normalized as core does on save, with the references in place.
        let stored = m
            .normalize_config(&cfg.config)
            .map_err(|e| anyhow!("config: {e}"))?
            .config;
        let files = files_of(m.as_ref(), &stored, &cfg.files)?;
        let prepared = Prepared::new(&cfg, &stored, &runner.http, &runner.env)?;
        let http = Arc::new(Http::new(prepared.http.clone()).context("cannot build the HTTP client")?);
        Ok(Self {
            id: cfg.provider.clone().unwrap_or_else(|| m.id().to_owned()),
            module: m,
            stored,
            files,
            prepared,
            http,
            max_download: u64::from(cfg.max_download_mib) * 1024 * 1024,
        })
    }

    /// A check's or a maintenance task's context, with the provider's store when there is one.
    fn ctx(
        &self,
        staging: &Path,
        cancel: CancellationToken,
        last_ok: Option<Timestamp>,
        store: Option<&Arc<RunStore>>,
    ) -> Ctx {
        let ctx = Ctx::new(self.http.clone(), &self.id, staging, self.max_download, cancel)
            .with_now(Timestamp::now(), last_ok);
        match store {
            Some(s) => ctx.with_store(s.clone()),
            None => ctx,
        }
    }

    /// One check: the module's result, and a cooldown it met.
    async fn check(
        &self,
        ctx: Ctx,
        state: Option<&Value>,
        last: Vec<Option<LastRun>>,
    ) -> (Result<ProviderCheck, CheckError>, Option<Timestamp>) {
        let feeds: Vec<FileCheck> = self
            .files
            .iter()
            .zip(last)
            .map(|((file, _), last)| FileCheck {
                file: file.clone(),
                last,
            })
            .collect();
        let select: Vec<String> = self.files.iter().map(|(f, _)| f.clone()).collect();
        let result = self
            .module
            .check(&ctx, &self.prepared.config, state, &feeds, &select)
            .await;
        (result, ctx.take_cooldown())
    }

    /// The result for `file` in `check`.
    fn outcome(check: &mut ProviderCheck, file: &str) -> Result<CheckOutcome, CheckError> {
        match check.files.iter().position(|(f, _)| f == file) {
            Some(i) => check.files.swap_remove(i).1,
            None => Err(CheckError::Failed(anyhow!(
                "the module gave no result for this file"
            ))),
        }
    }
}

fn ids(runner: &Runner) -> String {
    runner.modules.downloads.ids().collect::<Vec<_>>().join(", ")
}

/// The files to check and their formats: `files` as given, else the module's own file or its
/// default files (those that name one file, not a pattern).
fn files_of(m: &dyn DownloadModule, stored: &Value, files: &[FileSpec]) -> Result<Vec<(String, FeedFormat)>> {
    let default_format = |template: &Value| -> Result<FeedFormat> {
        serde_json::from_value(template["format"].clone()).context("the module's default feed has no format")
    };
    let chosen: Vec<(String, Option<FeedFormat>)> = if !files.is_empty() {
        files.iter().map(|f| (f.file.clone(), f.format)).collect()
    } else if let Some(fixed) = m.fixed_file_for(stored) {
        vec![(fixed.to_owned(), None)]
    } else {
        let defaults: Vec<(String, Option<FeedFormat>)> = m
            .default_files_for(stored)
            .into_iter()
            .filter(|(pattern, _)| !pattern.contains(['*', '?', '[', '{']))
            .map(|(file, template)| Ok((file, Some(default_format(&template)?))))
            .collect::<Result<_>>()?;
        if defaults.is_empty() {
            if m.can_list(stored) {
                // `check` lists the provider's files to choose from; `collect` refuses.
                return Ok(Vec::new());
            }
            bail!("name the files to check in the config's `files`");
        }
        defaults
    };
    let mut out: Vec<(String, FeedFormat)> = Vec::new();
    for (file, format) in chosen {
        m.check_file(stored, &file, false)
            .map_err(|e| anyhow!("file {file:?}: {e}"))?;
        let format = match format {
            Some(f) => f,
            None => default_format(&m.default_feed())?,
        };
        if !m.formats().contains(&format) {
            bail!(
                "file {file:?}: module {} doesn't write {} files",
                m.id(),
                format.as_str()
            );
        }
        if out.iter().any(|(f, _)| *f == file) {
            bail!("file {file:?} is named twice");
        }
        out.push((file, format));
    }
    Ok(out)
}

/// The lines in the file at `path`.
fn count_lines(path: &Path) -> Result<u64> {
    use std::io::BufRead;
    let mut r = std::io::BufReader::new(std::fs::File::open(path)?);
    let (mut n, mut buf) = (0u64, Vec::new());
    loop {
        buf.clear();
        if r.read_until(b'\n', &mut buf)? == 0 {
            return Ok(n);
        }
        n += 1;
    }
}

/// An error as the output and the database show it: secrets redacted, control characters escaped.
pub fn error_text(e: &dyn std::fmt::Display) -> String {
    picket_provider_sdk::sanitize_for_message(&redact_resolved(&format!("{e:#}")), 2000)
}

/// `check`: one check of each file, its outcome printed; changed files stay in `stage_dir`.
pub async fn check(
    runner: &Runner,
    module: &str,
    config: &Path,
    stage_dir: Option<PathBuf>,
    out: &mut (dyn Write + Send),
) -> Result<()> {
    let p = Provider::new(runner, module, config)?;
    let stage_dir = stage_dir.unwrap_or_else(std::env::temp_dir);
    say(out, format_args!("route: {}", p.prepared.route))?;
    // No database, so no provider store: a module that needs one fails here (`collect` keeps
    // one).
    let ctx = p.ctx(&stage_dir, runner.shutdown.child_token(), None, None);
    let (result, cooldown) = p.check(ctx, None, vec![None; p.files.len()]).await;
    if let Some(until) = cooldown {
        say(out, format_args!("cooldown: until {until}"))?;
    }
    let mut check = match result {
        Ok(c) => c,
        Err(e) => {
            say(out, format_args!("check: {}", outcome_of_error(&e)))?;
            return Err(anyhow!("{}", error_text(&e)));
        }
    };
    if p.files.is_empty() {
        let Some(listing) = &check.listing else {
            bail!("the module listed no files: name the files to check in the config's `files`");
        };
        say(
            out,
            format_args!(
                "listed {} files (name those to check in the config's `files`):",
                listing.files.len()
            ),
        )?;
        for f in &listing.files {
            say(
                out,
                format_args!("  {}", picket_provider_sdk::sanitize_for_message(f, 1024)),
            )?;
        }
        return Ok(());
    }
    let mut failed = 0;
    for (file, _) in &p.files {
        match Provider::outcome(&mut check, file) {
            Ok(CheckOutcome::Changed {
                version,
                file: mut staged,
                ..
            }) => {
                let lines = count_lines(staged.path())?;
                let size = staged.size();
                let path = staged
                    .take_temp_path()
                    .unwrap_or_else(|| staged.path().to_path_buf());
                say(out, format_args!("file {file}: changed"))?;
                say(out, format_args!("  version: {}", redact_resolved(&version)))?;
                say(
                    out,
                    format_args!("  staged: {} ({size} bytes, {lines} lines)", path.display()),
                )?;
            }
            Ok(CheckOutcome::Unchanged { .. }) => say(out, format_args!("file {file}: unchanged"))?,
            Err(e) => {
                if !matches!(e, CheckError::Missing) {
                    failed += 1;
                }
                say(out, format_args!("file {file}: {}", outcome_of_error(&e)))?;
            }
        }
    }
    if failed > 0 {
        bail!("{failed} of {} files failed", p.files.len());
    }
    Ok(())
}

fn outcome_of_error(e: &CheckError) -> String {
    match e {
        CheckError::Missing => "missing (the provider no longer has this file)".to_owned(),
        CheckError::RateLimited { .. } => format!("rate-limited: {}", error_text(e)),
        CheckError::RouteUnavailable(_) => format!("route-unavailable: {}", error_text(e)),
        CheckError::Failed(_) => format!("failed: {}", error_text(e)),
    }
}

/// `collect`: a check now, then one each `every` (without it, only the one), each file's lines
/// recorded in `db`.
pub async fn collect(
    runner: &Runner,
    module: &str,
    config: &Path,
    db_path: &Path,
    every: Option<Duration>,
    out: &mut (dyn Write + Send),
) -> Result<()> {
    let p = Provider::new(runner, module, config)?;
    if p.files.is_empty() {
        bail!(
            "name the files to collect in the config's `files` (`check` without them lists the provider's files)"
        );
    }
    let mut conn = db::open(db_path)?;
    let location = p.module.epoch_key(&p.stored);
    // One transaction: a file refused here leaves the database bound as it was.
    let moved = {
        let tx = conn.transaction()?;
        let moved = db::bind_provider(&tx, p.module.id(), &location)?;
        for (file, format) in &p.files {
            db::ensure_file(&tx, file, *format)?;
        }
        tx.commit()?;
        moved
    };
    if moved {
        say(
            out,
            format_args!("the provider's location changed: its state starts afresh"),
        )?;
    }
    // Staged files sit beside the database, on the same volume.
    let staging = db_path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .to_path_buf();
    let store = RunStore::open(db_path, &p.id)?;
    let shutdown = runner.shutdown.clone();
    loop {
        let started = Timestamp::now();
        let (next_conn, wait) = run_once(&p, conn, &staging, &store, shutdown.child_token(), out).await?;
        conn = next_conn;
        let Some(every) = every else {
            // Tasks the check made due at once run before the one check's run ends.
            maintain_due(&p, &staging, &store, shutdown.child_token(), out).await?;
            return Ok(());
        };
        let mut next = started + jiff::SignedDuration::try_from(every)?;
        if let Some(until) = wait {
            next = next.max(until);
        }
        say(out, format_args!("next check: {next}"))?;
        // Until the next check, the provider's maintenance tasks as they fall due.
        loop {
            let task = maintain_due(&p, &staging, &store, shutdown.child_token(), out).await?;
            let wake = task.map_or(next, |t| t.min(next));
            let sleep = Duration::try_from(wake.duration_since(Timestamp::now())).unwrap_or(Duration::ZERO);
            tokio::select! {
                () = shutdown.cancelled() => return Ok(()),
                () = tokio::time::sleep(sleep) => {}
            }
            if wake >= next {
                break;
            }
        }
    }
}

/// Runs the provider's maintenance tasks due now, as core does (`DownloadModule::maintain`), each
/// outcome printed; returns when the next task is due.
async fn maintain_due(
    p: &Provider,
    staging: &Path,
    store: &Arc<RunStore>,
    cancel: CancellationToken,
    out: &mut (dyn Write + Send),
) -> Result<Option<Timestamp>> {
    for task in store.due(Timestamp::now())? {
        // Read at each start: an earlier task's run takes its time.
        let Some((lease, rev)) = store.lease(&task, Timestamp::now())? else {
            continue;
        };
        let ctx = p.ctx(staging, cancel.clone(), None, Some(store));
        let r = tokio::time::timeout(
            picket_core::feeds::upkeep::DEADLINE,
            p.module.maintain(&ctx, &p.prepared.config, &task),
        )
        .await
        .unwrap_or_else(|_| Err(anyhow!("the task timed out")));
        match r {
            Ok(()) => {
                store.succeeded(&task, rev, &lease)?;
                say(out, format_args!("maintenance {task}: ok"))?;
            }
            Err(e) => say(
                out,
                format_args!(
                    "maintenance {task}: failed (runs again at {}): {}",
                    lease.retry_at,
                    error_text(&e)
                ),
            )?,
        }
    }
    // Read again: a run may have scheduled a task, or rescheduled itself.
    store.next()
}

/// One collect run: the check, then every file's outcome recorded. Returns the connection and
/// when the provider may be asked again, if a cooldown or a rate limit says so.
async fn run_once(
    p: &Provider,
    mut conn: rusqlite::Connection,
    staging: &Path,
    store: &Arc<RunStore>,
    cancel: CancellationToken,
    out: &mut (dyn Write + Send),
) -> Result<(rusqlite::Connection, Option<Timestamp>)> {
    let started = Timestamp::now();
    let (state, last_ok) = db::provider_state(&conn)?;
    let mut last = Vec::new();
    for (file, _) in &p.files {
        last.push(db::last_run(&conn, file)?);
    }
    let ctx = p.ctx(staging, cancel, last_ok, Some(store));
    let (mut result, cooldown) = p.check(ctx, state.as_ref(), last).await;
    // A server cooldown, or the latest rate limit the provider or a file met.
    let limits = match &result {
        Err(CheckError::RateLimited { until }) => vec![*until],
        Err(_) => vec![],
        Ok(c) => c
            .files
            .iter()
            .filter_map(|(_, r)| match r {
                Err(CheckError::RateLimited { until }) => Some(*until),
                _ => None,
            })
            .collect(),
    };
    let wait = cooldown.into_iter().chain(limits).max();
    let route = p.prepared.route.clone();
    let files = p.files.clone();
    let (conn, lines_out) = tokio::task::spawn_blocking(move || -> Result<_> {
        let lines = record(&mut conn, &files, &mut result, started, &route)?;
        Ok((conn, lines))
    })
    .await??;
    say(out, format_args!("check at {started} via {}", p.prepared.route))?;
    for l in lines_out {
        say(out, format_args!("  {l}"))?;
    }
    Ok((conn, wait))
}

/// Records a check's outcome for each file in one transaction; returns a line per file for the
/// output.
fn record(
    conn: &mut rusqlite::Connection,
    files: &[(String, FeedFormat)],
    result: &mut Result<ProviderCheck, CheckError>,
    started: Timestamp,
    route: &str,
) -> Result<Vec<String>> {
    let tx = conn.transaction()?;
    let now = Timestamp::now();
    let mut lines = Vec::new();
    let run = |file, outcome| base_run(file, route, started, now, outcome);
    match result {
        Err(e) => {
            let (outcome, text) = error_outcome(e);
            for (file, _) in files {
                db::add_run(
                    &tx,
                    &db::Run {
                        error: text.as_deref(),
                        ..run(file, outcome)
                    },
                )?;
                lines.push(format!("{file}: {outcome}{}", suffix(&text)));
            }
        }
        Ok(check) => {
            db::set_provider(&tx, &check.state, started)?;
            for (file, format) in files {
                match Provider::outcome(check, file) {
                    Ok(CheckOutcome::Changed {
                        updated_at,
                        version,
                        state,
                        file: staged,
                        bytes,
                        ..
                    }) => {
                        let (n, new) = db::record_download(&tx, file, *format, staged.path(), started)?;
                        db::set_last_run(
                            &tx,
                            file,
                            &LastRun {
                                updated_at,
                                version: version.clone(),
                                state,
                            },
                        )?;
                        let version = redact_resolved(&version);
                        db::add_run(
                            &tx,
                            &db::Run {
                                version: Some(&version),
                                bytes,
                                lines: Some(n),
                                ..run(file, "changed")
                            },
                        )?;
                        lines.push(format!(
                            "{file}: changed, {n} lines ({new} new), version {version}"
                        ));
                        drop(staged);
                    }
                    Ok(CheckOutcome::Unchanged { state, bytes, .. }) => {
                        db::record_unchanged(&tx, file, started)?;
                        if let Some(state) = state
                            && let Some(mut last) = db::last_run(&tx, file)?
                        {
                            last.state = state;
                            db::set_last_run(&tx, file, &last)?;
                        }
                        db::add_run(
                            &tx,
                            &db::Run {
                                bytes,
                                ..run(file, "unchanged")
                            },
                        )?;
                        lines.push(format!("{file}: unchanged"));
                    }
                    Err(e) => {
                        let (outcome, text) = error_outcome(&e);
                        db::add_run(
                            &tx,
                            &db::Run {
                                error: text.as_deref(),
                                ..run(file, outcome)
                            },
                        )?;
                        lines.push(format!("{file}: {outcome}{}", suffix(&text)));
                    }
                }
            }
        }
    }
    tx.commit()?;
    Ok(lines)
}

fn base_run<'a>(
    file: &'a str,
    route: &'a str,
    started_at: Timestamp,
    finished_at: Timestamp,
    outcome: &'static str,
) -> db::Run<'a> {
    db::Run {
        file,
        started_at,
        finished_at,
        route,
        outcome,
        version: None,
        bytes: 0,
        lines: None,
        error: None,
    }
}

fn suffix(text: &Option<String>) -> String {
    text.as_ref().map(|t| format!(": {t}")).unwrap_or_default()
}

fn error_outcome(e: &CheckError) -> (&'static str, Option<String>) {
    match e {
        CheckError::Missing => ("missing", None),
        CheckError::RateLimited { .. } => ("rate-limited", Some(error_text(e))),
        CheckError::RouteUnavailable(_) => ("route-unavailable", Some(error_text(e))),
        CheckError::Failed(_) => ("failed", Some(error_text(e))),
    }
}
