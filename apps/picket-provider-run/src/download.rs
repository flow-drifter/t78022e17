//! `check` and `collect`: a download module's check as core runs it (the provider's config
//! normalized and its secrets resolved, the HTTP client on the provider's route, the staging
//! directory and size cap), once, or on a schedule with every line recorded in SQLite.

use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use jiff::Timestamp;
use picket_api::files::MissingFile as _;
use picket_core::clock::Clock;
use picket_core::config::model::Trigger;
use picket_core::feeds::schedule;
use picket_download::client::Http;
use picket_download::plugin::Plugin;
use picket_download::process::Program;
use picket_download::{
    CheckError, CheckOutcome, Ctx, DownloadModule, FeedFormat, FileCheck, LastRun, ProviderCheck, dates,
};
use picket_provider_sdk::download::{NewFiles, glob};
use picket_provider_sdk::secrets::redact_resolved;
use serde_json::Value;
use tokio::sync::{Notify, mpsc};
use tokio_util::sync::CancellationToken;

use crate::config::{FileSpec, Prepared, PreparedSqs, RunConfig};
use crate::db;
use crate::sqs;
use crate::store::RunStore;
use crate::{Runner, say};

/// Files, or patterns of files, and the format each is read as.
type Files = Vec<(String, FeedFormat)>;

/// A download provider ready to check: the module, its stored config (references in place), the
/// files and patterns it selects, and what the run gives it.
struct Provider {
    module: Arc<dyn DownloadModule>,
    id: String,
    stored: Value,
    files: Files,
    /// Selects files of the module's listing.
    patterns: Files,
    prepared: Prepared,
    http: Arc<Http>,
    /// Where `collect` keeps each file's current content.
    files_dir: Option<PathBuf>,
    max_download: u64,
    sqs: Option<PreparedSqs>,
}

/// What a check gave.
struct Checked {
    result: Result<ProviderCheck, CheckError>,
    /// A server cooldown it met.
    cooldown: Option<Timestamp>,
    listing_incomplete: bool,
}

/// The plugin in the file `path`, ready to work with `config`.
async fn plugin(path: &str, config: &Value) -> Result<Arc<dyn DownloadModule>> {
    let program = Program::new(path);
    let described = program
        .describe_module()
        .await
        .map_err(|e| anyhow!("{path}: {e}"))?;
    let plugin = Plugin::new(path.to_owned(), described.module, [], Ok(Arc::new(program)));
    plugin.describe(config).await;
    Ok(Arc::new(plugin))
}

impl Provider {
    async fn new(
        runner: &Runner,
        module: &str,
        config: &Path,
        with_sqs: bool,
        every: Option<Duration>,
    ) -> Result<Self> {
        let cfg = RunConfig::load(config)?;
        // No module's id has a slash.
        let m = if module.contains('/') {
            tokio::select! {
                m = plugin(module, &cfg.config) => m?,
                () = runner.shutdown.cancelled() => bail!("stopped"),
            }
        } else {
            let linked = runner.modules.downloads.get(module);
            linked.ok_or_else(|| anyhow!("{module:?} is not a download module ({})", ids(runner)))?
        };
        if with_sqs && cfg.sqs.is_some() && every.is_some() {
            bail!(
                "cannot use --every with an sqs trigger in the config; set sqs.backstop for the fallback interval"
            );
        }
        // Checked and normalized as core does on save, with the references in place.
        let stored = m
            .normalize_config(&cfg.config)
            .map_err(|e| anyhow!("config: {e}"))?
            .config;
        let (files, patterns) = files_of(m.as_ref(), &stored, &cfg.files)?;
        let prepared = Prepared::new(&cfg, &stored, &runner.http, &runner.env)?;
        let sqs = if with_sqs {
            cfg.sqs
                .as_ref()
                .map(|s| {
                    PreparedSqs::new(
                        &cfg,
                        s,
                        &stored,
                        m.receives_sqs_messages(),
                        &runner.http,
                        &runner.env,
                    )
                })
                .transpose()?
        } else {
            None
        };
        let http = Arc::new(Http::new(prepared.http.clone()).context("cannot build the HTTP client")?);
        Ok(Self {
            id: cfg.provider.clone().unwrap_or_else(|| m.id().to_owned()),
            module: m,
            stored,
            files,
            patterns,
            prepared,
            http,
            files_dir: None,
            max_download: u64::from(cfg.max_download_mib) * 1024 * 1024,
            sqs,
        })
    }

    /// A check's or a maintenance task's context, with the provider's store when there is one.
    fn ctx(
        &self,
        staging: &Path,
        clock: &Arc<Clock>,
        cancel: CancellationToken,
        last_ok: Option<Timestamp>,
        store: Option<&Arc<RunStore>>,
    ) -> Ctx {
        let ctx = Ctx::new(self.http.clone(), &self.id, staging, self.max_download, cancel)
            .with_now(clock.now(), last_ok)
            .with_clock(clock.clone());
        match store {
            Some(s) => ctx.with_store(s.clone()),
            None => ctx,
        }
    }

    /// One check of `files`.
    async fn check(
        &self,
        ctx: Ctx,
        files: &[(String, FeedFormat)],
        state: Option<&Value>,
        last: Vec<Option<LastRun>>,
    ) -> Checked {
        let feeds: Vec<FileCheck> = files
            .iter()
            .zip(last)
            .map(|((file, _), last)| FileCheck {
                file: file.clone(),
                last,
            })
            .collect();
        let select: Vec<String> = files
            .iter()
            .chain(&self.patterns)
            .map(|(f, _)| f.clone())
            .collect();
        // As core does: what an archive holds of the new files comes with their names.
        let (module, stored, patterns) = (self.module.clone(), self.stored.clone(), self.patterns.clone());
        let ctx = ctx.with_new_files(NewFiles {
            wanted: Arc::new(move |file| selected(module.as_ref(), &stored, &patterns, file).is_some()),
            most: usize::MAX,
        });
        let mut result = self
            .module
            .check(&ctx, &self.prepared.config, state, &feeds, &select)
            .await;
        let had = feeds.iter().filter(|f| f.last.is_some());
        let had: HashSet<&str> = had.map(|f| f.file.as_str()).collect();
        for (file, r) in result.iter_mut().flat_map(|c| &mut c.files) {
            if matches!(r, Ok(CheckOutcome::Unchanged { .. })) && !had.contains(file.as_str()) {
                *r = Err(CheckError::NothingDownloaded);
            }
        }
        Checked {
            result,
            cooldown: ctx.take_cooldown(),
            listing_incomplete: ctx.take_listing_incomplete().is_some(),
        }
    }

    /// Adds to `files` those of `check`'s listing that a pattern selects now and that the check gave too. The
    /// others are returned: for these the caller checks all files again, as core checks the feeds a listing
    /// adds. `fresh`: the module had no state, so it gave its listing if it has one.
    fn add(&self, check: &ProviderCheck, fresh: bool, files: &mut Files) -> Files {
        // A source of one file lists none, so a pattern selects it by its fixed name.
        let fixed = self.module.fixed_file_for(&self.stored);
        let fixed = fixed.as_deref().filter(|_| fresh && check.listing.is_none());
        let listed = check.listing.iter().flat_map(|l| &l.files).map(String::as_str);
        let changed = check.files.iter();
        let changed = changed.filter(|(_, r)| matches!(r, Ok(CheckOutcome::Changed { .. })));
        let changed: HashSet<&str> = changed.map(|(f, _)| f.as_str()).collect();
        let mut known: HashSet<&str> = files.iter().map(|(f, _)| f.as_str()).collect();
        let (given, others): (Files, Files) = listed
            .chain(fixed)
            .filter(|f| known.insert(f))
            .filter_map(|f| Some((f.to_owned(), self.selects(f)?)))
            .partition(|(f, _)| changed.contains(f.as_str()));
        files.extend(given);
        others
    }

    /// The files named, and those a pattern selected in an earlier check.
    fn known_files(&self, conn: &rusqlite::Connection) -> Result<Files> {
        let mut files = self.files.clone();
        // The database gives each name once.
        for file in db::file_names(conn)? {
            if !self.files.iter().any(|(f, _)| *f == file)
                && let Some(format) = self.selects(&file)
            {
                files.push((file, format));
            }
        }
        Ok(files)
    }

    /// The patterns, as the database keeps them to see an edit.
    fn patterns_text(&self) -> String {
        let patterns: Vec<&str> = self.patterns.iter().map(|(p, _)| p.as_str()).collect();
        patterns.join("\n")
    }

    /// The format of `file` when a pattern selects it.
    fn selects(&self, file: &str) -> Option<FeedFormat> {
        selected(self.module.as_ref(), &self.stored, &self.patterns, file)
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

/// The format of `file` when one of `patterns` selects it.
fn selected(
    m: &dyn DownloadModule,
    stored: &Value,
    patterns: &[(String, FeedFormat)],
    file: &str,
) -> Option<FeedFormat> {
    let first = patterns.iter().find(|(p, _)| glob::matches(p, file))?;
    m.check_file(stored, file, false).is_ok().then_some(first.1)
}

fn ids(runner: &Runner) -> String {
    runner.modules.downloads.ids().join(", ")
}

/// The files to check and the patterns that select more from the module's listing: `files` as
/// given, else the module's own file or its default files.
fn files_of(m: &dyn DownloadModule, stored: &Value, files: &[FileSpec]) -> Result<(Files, Files)> {
    // Without one, core detects it; any line format shows whether the file downloads.
    let default_format = |template: &Value| -> Result<FeedFormat> {
        template.get("format").map_or(Ok(FeedFormat::Adblock), |f| {
            serde_json::from_value(f.clone()).context("the module's default feed has an unknown format")
        })
    };
    // Each name, whether it is a pattern, and its format.
    let chosen: Vec<(String, bool, Option<FeedFormat>)> = if !files.is_empty() {
        files
            .iter()
            .map(|f| match (&f.file, &f.pattern) {
                (Some(file), None) => Ok((file.clone(), false, f.format)),
                (None, Some(_)) if !m.can_list(stored) => {
                    bail!("module {} doesn't list its files: name each as `file`", m.id())
                }
                (None, Some(pattern)) => Ok((pattern.clone(), true, f.format)),
                _ => bail!("an entry of the config's `files` has either a `file` or a `match`"),
            })
            .collect::<Result<_>>()?
    } else if let Some(fixed) = m.fixed_file_for(stored) {
        vec![(fixed, false, None)]
    } else {
        m.default_files_for(stored)
            .into_iter()
            .map(|(file, template)| {
                let pattern = m.can_list(stored) && glob::is_glob(&file);
                Ok((file, pattern, Some(default_format(&template)?)))
            })
            .collect::<Result<_>>()?
    };
    if chosen.is_empty() && !m.can_list(stored) {
        bail!("name the files to check in the config's `files`");
    }
    let (mut out, mut patterns) = (Files::new(), Files::new());
    for (file, pattern, format) in chosen {
        m.check_file(stored, &file, pattern)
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
        let to = if pattern { &mut patterns } else { &mut out };
        if to.iter().any(|(f, _)| *f == file) {
            bail!("file {file:?} is named twice");
        }
        to.push((file, format));
    }
    Ok((out, patterns))
}

/// Puts a changed `file` in `dir` under its own name, whole or not at all (blocking).
fn save(dir: &Path, file: &str, staged: &Path) -> Result<()> {
    use std::path::Component;
    let name = Path::new(file);
    // The provider chose the name.
    if !name.components().all(|c| matches!(c, Component::Normal(_))) {
        bail!("its name can't be a path under {}", dir.display());
    }
    let to = dir.join(name);
    std::fs::create_dir_all(to.parent().unwrap_or(dir))?;
    // A staged file's name is its own, so no two copies meet.
    let mut part = std::ffi::OsString::from(".");
    part.push(staged.file_name().unwrap_or_default());
    let part = dir.join(part);
    let saved = std::fs::copy(staged, &part)
        .and_then(|_| std::fs::File::open(&part)?.sync_all())
        .and_then(|()| std::fs::rename(&part, &to));
    if let Err(e) = saved {
        #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
        let _ = std::fs::remove_file(&part);
        return Err(e.into());
    }
    Ok(())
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
    let p = Provider::new(runner, module, config, false, None).await?;
    let stage_dir = stage_dir.unwrap_or_else(std::env::temp_dir);
    say(out, format_args!("route: {}", p.prepared.route))?;
    // No database, so no provider store: a module that needs one fails here (`collect` keeps
    // one).
    let ctx = || {
        p.ctx(
            &stage_dir,
            &runner.clock,
            runner.shutdown.child_token(),
            None,
            None,
        )
    };
    let mut files = p.files.clone();
    let mut follow_up = false;
    let mut check = loop {
        let none = vec![None; files.len()];
        let checked = p.check(ctx(), &files, None, none).await;
        if let Some(until) = checked.cooldown {
            say(out, format_args!("cooldown: until {until}"))?;
        }
        let check = match checked.result {
            Ok(c) => c,
            Err(e) => {
                say(out, format_args!("check: {}", outcome_of_error(&e)))?;
                return Err(anyhow!("{}", error_text(&e)));
            }
        };
        let added = p.add(&check, true, &mut files);
        // Once: a source may list another new file each time.
        if added.is_empty() || follow_up || checked.cooldown.is_some() {
            for (file, _) in &added {
                say(out, format_args!("file {file}: found, not checked"))?;
            }
            break check;
        }
        files.extend(added);
        follow_up = true;
    };
    if files.is_empty() {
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
    for (file, _) in &files {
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
        bail!("{failed} of {} files failed", files.len());
    }
    Ok(())
}

fn outcome_of_error(e: &CheckError) -> String {
    match e {
        CheckError::Missing => "missing (the provider no longer has this file)".to_owned(),
        CheckError::RateLimited { .. } => format!("rate-limited: {}", error_text(e)),
        CheckError::RouteUnavailable(_) => format!("route-unavailable: {}", error_text(e)),
        CheckError::NothingDownloaded | CheckError::OverDownloadLimit(_) | CheckError::Failed(_) => {
            format!("failed: {}", error_text(e))
        }
    }
}

/// `collect`: a check now, then one each `every` (or driven by an SQS trigger when `sqs` is set
/// in the config; without either, only the one), each file's lines recorded in `db`, and its
/// current content kept in `files_dir`.
pub async fn collect(
    runner: &Runner,
    module: &str,
    config: &Path,
    db_path: &Path,
    files_dir: Option<PathBuf>,
    every: Option<Duration>,
    out: &mut (dyn Write + Send),
) -> Result<()> {
    let mut p = Provider::new(runner, module, config, true, every).await?;
    p.files_dir = files_dir;
    if p.files.is_empty() && p.patterns.is_empty() {
        bail!(
            "name the files to collect in the config's `files` (`check` without them lists the provider's files)"
        );
    }
    // Refused before the database or the provider is touched: otherwise a file the runner can't
    // keep is bound to its format and downloaded first, and its binding blocks a corrected config.
    for (file, format) in p.files.iter().chain(&p.patterns) {
        if let Err(e) = db::rules_format(*format) {
            bail!("file {file:?}: {e}");
        }
    }
    let sqs_cfg = p.sqs.take();
    let mut conn = db::open(db_path)?;
    // The provider chooses the names of the files kept there.
    if let Some(dir) = &p.files_dir
        && let Some(dir) = tokio::fs::canonicalize(dir).await.missing_as_none()?
        && tokio::fs::canonicalize(db_path).await?.starts_with(dir)
    {
        bail!("--files-dir holds the database: name a directory for the files alone");
    }
    let location = p.module.epoch_key(&p.stored);
    // One transaction: a file refused here leaves the database bound as it was.
    let moved = {
        let tx = db::write_tx(&mut conn)?;
        let moved = db::bind_provider(&tx, p.module.id(), &location)?;
        for (file, format) in &p.files {
            db::ensure_file(&tx, file, *format)?;
        }
        // And each file a pattern selected before: one with another format is refused here too.
        for file in db::file_names(&tx)? {
            if !p.files.iter().any(|(f, _)| *f == file)
                && let Some(format) = p.selects(&file)
            {
                db::ensure_file(&tx, &file, format)?;
            }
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
    let clock = Arc::clone(&runner.clock);
    let store = RunStore::open(db_path, &p.id, Arc::clone(&clock))?;
    let shutdown = runner.shutdown.clone();
    if let Some(sqs_cfg) = sqs_cfg {
        return collect_sqs(
            &p, sqs_cfg, conn, db_path, &staging, &store, &clock, shutdown, out,
        )
        .await;
    }
    // A pause the server asked for before a restart still holds.
    let paused = db::schedule_state(&conn)?
        .cooldown_until
        .and_then(|until| dates::bound_cooldown(until, clock.now()));
    if let Some(until) = paused {
        if every.is_none() {
            say(
                out,
                format_args!("no check: the server's cooldown lasts until {until}"),
            )?;
            maintain_due(&p, &staging, &store, &clock, shutdown.child_token(), out).await?;
            return Ok(());
        }
        if !wait_until(&p, &staging, &store, &clock, &shutdown, until, out).await? {
            return Ok(());
        }
    }
    loop {
        let started = clock.now();
        let (next_conn, outcome) = run_once(
            &p,
            conn,
            &staging,
            &store,
            &clock,
            shutdown.child_token(),
            false,
            false,
            out,
        )
        .await?;
        conn = next_conn;
        let RunOutcome::Done { wait } = outcome else {
            return Ok(());
        };
        if shutdown.is_cancelled() {
            return Ok(());
        }
        let Some(every) = every else {
            // Tasks the check made due at once run before the one check's run ends.
            maintain_due(&p, &staging, &store, &clock, shutdown.child_token(), out).await?;
            return Ok(());
        };
        let mut next = started + jiff::SignedDuration::try_from(every)?;
        if let Some(until) = wait {
            next = next.max(until);
        }
        if !wait_until(&p, &staging, &store, &clock, &shutdown, next, out).await? {
            return Ok(());
        }
    }
}

/// Waits for the next check at `next`, running the provider's maintenance tasks as they fall
/// due. False when the run is shutting down.
async fn wait_until(
    p: &Provider,
    staging: &Path,
    store: &Arc<RunStore>,
    clock: &Arc<Clock>,
    shutdown: &CancellationToken,
    next: Timestamp,
    out: &mut (dyn Write + Send),
) -> Result<bool> {
    say(out, format_args!("next check: {next}"))?;
    loop {
        let task = maintain_due(p, staging, store, clock, shutdown.child_token(), out).await?;
        let (now, mono) = clock.sample();
        let wake = task.map_or(next, |t| t.min(next));
        if wake <= now {
            if now >= next {
                return Ok(true);
            }
            continue;
        }
        let sleep = Duration::try_from(wake.duration_since(now)).unwrap_or(Duration::ZERO);
        let deadline = mono + sleep;
        tokio::select! {
            () = shutdown.cancelled() => return Ok(false),
            () = clock.sleep_until(deadline) => {}
        }
        if clock.now() >= next {
            return Ok(true);
        }
    }
}

/// Marks a provider check in flight while held; clearing the flag and notifying the SQS poller on
/// drop ensures polling resumes immediately after the check commits.
struct CheckGuard<'a> {
    checking: &'a AtomicBool,
    checked: &'a Notify,
}

impl<'a> CheckGuard<'a> {
    fn enter(checking: &'a AtomicBool, checked: &'a Notify) -> Self {
        checking.store(true, Ordering::Release);
        Self { checking, checked }
    }
}

impl Drop for CheckGuard<'_> {
    fn drop(&mut self) {
        self.checking.store(false, Ordering::Release);
        self.checked.notify_waiters();
    }
}

fn drain_events(events: &mut mpsc::Receiver<String>, out: &mut (dyn Write + Send)) -> Result<()> {
    while let Ok(line) = events.try_recv() {
        say(out, format_args!("{line}"))?;
    }
    Ok(())
}

fn next_sqs_due(trigger: &Trigger, now: Timestamp, st: &db::ScheduleState) -> (Timestamp, bool) {
    let trigger_next = schedule::trigger_next(trigger, now, st.last_check_at);
    let asks: Vec<Timestamp> = if st.failures > 0 {
        schedule::feed_ask(&schedule::Inputs {
            now,
            schedule: trigger,
            last_check: st.last_check_at,
            failures: st.failures,
            expires_s: None,
            last_download: None,
            learner: None,
            cost_factor: 1.0,
        })
        .into_iter()
        .collect()
    } else {
        Vec::new()
    };
    let backoff = asks.first().copied();
    let mut due = schedule::provider_due(&schedule::ProviderDue {
        now,
        trigger,
        last_check: st.last_check_at,
        asks,
        trigger_next,
        globs: false,
        now_wanted: st.nudged_at.is_some(),
    });
    if let Some(b) = backoff {
        due = due.max(b);
    }
    if let Some(until) = st.cooldown_until {
        due = due.max(until);
    }
    let backstop_due = trigger_next.is_some_and(|t| t <= now);
    let is_sqs = st.last_check_at.is_some() && st.nudged_at.is_some() && !backstop_due;
    (due, is_sqs)
}

/// SQS-triggered `collect` loop: polls SQS concurrently, runs downloads on matching messages
/// (respecting `min_interval`) and on `backstop` when idle, and runs maintenance tasks as due.
#[expect(
    clippy::too_many_arguments,
    reason = "wires the prepared provider, SQS config, SQLite state, clock, shutdown token, and output"
)]
async fn collect_sqs(
    p: &Provider,
    sqs_cfg: PreparedSqs,
    mut conn: rusqlite::Connection,
    db_path: &Path,
    staging: &Path,
    store: &Arc<RunStore>,
    clock: &Arc<Clock>,
    shutdown: CancellationToken,
    out: &mut (dyn Write + Send),
) -> Result<()> {
    db::purge_other_queue_pending(&mut conn, &sqs_cfg.queue_url)?;
    let poll_conn = db::open(db_path)?;
    say(out, format_args!("sqs route: {}", sqs_cfg.route))?;
    let trigger = Trigger::Sqs {
        queue: String::new(),
        conditions: Vec::new(),
        backstop: sqs_cfg.backstop,
        min_interval: sqs_cfg.min_interval,
    };
    let checking = Arc::new(AtomicBool::new(false));
    let checked = Arc::new(Notify::new());
    let nudged = Arc::new(Notify::new());
    let (events_tx, mut events_rx) = mpsc::channel(128);
    let poll_cancel = shutdown.child_token();
    let mut poller = tokio::spawn(sqs::run(
        sqs_cfg.client,
        sqs_cfg.queue_url,
        sqs_cfg.conditions,
        p.module.receives_sqs_messages(),
        poll_conn,
        Arc::clone(clock),
        poll_cancel.clone(),
        Arc::clone(&checking),
        Arc::clone(&checked),
        Arc::clone(&nudged),
        events_tx,
    ));
    let mut poller_done = false;

    let result: Result<()> = async {
        let mut last_announced: Option<Timestamp> = None;
        let mut events_open = true;
        loop {
            drain_events(&mut events_rx, out)?;
            if shutdown.is_cancelled() {
                return Ok(());
            }
            if !poller_done && poller.is_finished() {
                poller_done = true;
                match (&mut poller).await {
                    Ok(()) if shutdown.is_cancelled() => return Ok(()),
                    Ok(()) => bail!("SQS poller stopped unexpectedly"),
                    Err(e) => bail!("SQS poller task failed: {e}"),
                }
            }
            // Register the wake notification before reading `nudged_at` so a concurrent nudge
            // committed during this check cannot be missed.
            let wake_nudge = nudged.notified();
            tokio::pin!(wake_nudge);
            wake_nudge.as_mut().enable();

            let now = clock.now();
            let sched = db::schedule_state(&conn)?;
            let (due, is_sqs) = next_sqs_due(&trigger, now, &sched);
            if due <= now {
                let guard = CheckGuard::enter(&checking, &checked);
                let (next_conn, outcome) = run_once(
                    p,
                    conn,
                    staging,
                    store,
                    clock,
                    shutdown.child_token(),
                    is_sqs,
                    false,
                    out,
                )
                .await?;
                conn = next_conn;
                drop(guard);
                last_announced = None;
                drain_events(&mut events_rx, out)?;
                if shutdown.is_cancelled() || matches!(outcome, RunOutcome::Cancelled) {
                    return Ok(());
                }
                let _ = maintain_due(p, staging, store, clock, shutdown.child_token(), out).await?;
                continue;
            }

            let next_task = maintain_due(p, staging, store, clock, shutdown.child_token(), out).await?;
            drain_events(&mut events_rx, out)?;
            if shutdown.is_cancelled() {
                return Ok(());
            }
            let sched = db::schedule_state(&conn)?;
            let (now, mono) = clock.sample();
            let (due, _) = next_sqs_due(&trigger, now, &sched);
            if last_announced != Some(due) {
                say(out, format_args!("next check: {due}"))?;
                last_announced = Some(due);
            }
            let wake = next_task.map_or(due, |t| t.min(due));
            if wake <= now {
                continue;
            }
            let sleep = Duration::try_from(wake.duration_since(now)).unwrap_or(Duration::ZERO);
            let deadline = mono + sleep;
            tokio::select! {
                () = shutdown.cancelled() => return Ok(()),
                res = &mut poller, if !poller_done => {
                    poller_done = true;
                    match res {
                        Ok(()) if shutdown.is_cancelled() => return Ok(()),
                        Ok(()) => bail!("SQS poller stopped unexpectedly"),
                        Err(e) => bail!("SQS poller task failed: {e}"),
                    }
                }
                line = events_rx.recv(), if events_open => match line {
                    Some(line) => say(out, format_args!("{line}"))?,
                    None => events_open = false,
                },
                () = &mut wake_nudge => {}
                () = clock.sleep_until(deadline) => {}
            }
        }
    }
    .await;

    poll_cancel.cancel();
    if !poller_done {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "poller task exits on cancellation; join error is not actionable during shutdown"
        )]
        let _ = poller.await;
    }
    if result.is_ok() {
        drain_events(&mut events_rx, out)?;
    }
    result
}

/// Runs the provider's maintenance tasks due now, as core does (`DownloadModule::maintain`), each
/// outcome printed; returns when the next task is due.
async fn maintain_due(
    p: &Provider,
    staging: &Path,
    store: &Arc<RunStore>,
    clock: &Arc<Clock>,
    cancel: CancellationToken,
    out: &mut (dyn Write + Send),
) -> Result<Option<Timestamp>> {
    for task in store.due(clock.now())? {
        if cancel.is_cancelled() {
            return Ok(None);
        }
        // Read at each start: an earlier task's run takes its time.
        let Some((lease, rev)) = store.lease(&task, clock.now())? else {
            continue;
        };
        let ctx = p.ctx(staging, clock, cancel.clone(), None, Some(store));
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
                if cancel.is_cancelled() {
                    return Ok(None);
                }
            }
            Err(_) if cancel.is_cancelled() => return Ok(None),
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

enum RunOutcome {
    Cancelled,
    Done { wait: Option<Timestamp> },
}

/// One collect run: the check, then every file's outcome recorded. Returns the connection and
/// whether it completed (with any cooldown or rate limit) or was cancelled on shutdown.
#[expect(
    clippy::too_many_arguments,
    reason = "runs one check with its provider, SQLite connection, store, clock, shutdown token, and what set it off"
)]
async fn run_once(
    p: &Provider,
    mut conn: rusqlite::Connection,
    staging: &Path,
    store: &Arc<RunStore>,
    clock: &Arc<Clock>,
    cancel: CancellationToken,
    sqs_triggered: bool,
    follow_up: bool,
    out: &mut (dyn Write + Send),
) -> Result<(rusqlite::Connection, RunOutcome)> {
    let started = clock.now();
    let receives_sqs_messages = p.module.receives_sqs_messages();
    let pstate = db::provider_state(&conn)?;
    let mut files = p.known_files(&conn)?;
    let mut last = Vec::new();
    for (file, _) in &files {
        // One without a copy in `files_dir` is downloaded again. So is one whose copy can't be looked at:
        // making it anew then fails that file alone.
        let kept = match &p.files_dir {
            Some(dir) => tokio::fs::metadata(dir.join(file)).await.is_ok(),
            None => true,
        };
        last.push(if kept { db::last_run(&conn, file)? } else { None });
    }
    // After an edit of the patterns the module lists again, as in core: with its state it may give no
    // listing when the source hasn't changed.
    let patterns = p.patterns_text();
    let edited = pstate
        .patterns
        .as_deref()
        .is_some_and(|before| before != patterns);
    let state = pstate.state.as_ref().filter(|_| !edited);
    // The messages say what changed. A file with no download needs a full check, which has none.
    let full = pstate.last_ok_at.is_none() || edited || last.iter().any(Option::is_none);
    let sqs_delivery = if sqs_triggered && receives_sqs_messages && !full {
        db::load_pending_sqs_delivery(&conn, pstate.nudge_seq, pstate.sqs_overflow_seq)?
    } else {
        None
    };
    let mut ctx = p.ctx(staging, clock, cancel.clone(), pstate.last_ok_at, Some(store));
    if let Some(delivery) = sqs_delivery {
        ctx = ctx.with_sqs(delivery);
    }
    let Checked {
        mut result,
        cooldown,
        listing_incomplete,
    } = p.check(ctx, &files, state, last).await;
    let added = result
        .as_ref()
        .map_or_else(|_| vec![], |c| p.add(c, state.is_none(), &mut files));
    let cancelled = cancel.is_cancelled();
    // If shutdown aborted the check before any file succeeded, skip recording a spurious
    // cancellation failure and keep `last_check_at` and any pending SQS nudge as they were.
    // Completed file results are always recorded so downloaded lines and rotated provider state
    // are never dropped.
    let any_file_ok = result
        .as_ref()
        .is_ok_and(|c| c.files.iter().any(|(_, r)| r.is_ok()));
    if cancelled && !any_file_ok {
        return Ok((conn, RunOutcome::Cancelled));
    }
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
    // The files found are checked at once, but not twice: a source may list another new file each time.
    // Those left then make the check incomplete, so the next one comes after a backoff.
    let again = !added.is_empty() && !follow_up && wait.is_none();
    let incomplete = listing_incomplete || (!added.is_empty() && !again);
    let route = p.prepared.route.clone();
    let files_dir = p.files_dir.clone();
    // No line of a file says what happened.
    let no_files = (files.is_empty() && added.is_empty()).then(|| match &result {
        Ok(_) if listing_incomplete => "the provider's listing is incomplete".to_owned(),
        Ok(_) => "no listed file matches".to_owned(),
        Err(e) => outcome_of_error(e),
    });
    let finished = clock.now();
    let seen_nudge_seq = pstate.nudge_seq;
    let (conn, lines_out) = tokio::task::spawn_blocking(move || -> Result<_> {
        let lines = record(
            &mut conn,
            &files,
            &added,
            files_dir.as_deref(),
            &mut result,
            started,
            finished,
            seen_nudge_seq,
            receives_sqs_messages,
            incomplete,
            cancelled,
            wait,
            &route,
            &patterns,
        )?;
        Ok((conn, lines))
    })
    .await??;
    say(out, format_args!("check at {started} via {}", p.prepared.route))?;
    if let Some(why) = no_files {
        say(out, format_args!("  {why}"))?;
    }
    for l in lines_out {
        say(out, format_args!("  {l}"))?;
    }
    if again && !cancel.is_cancelled() {
        // The files found are in the database now. All are checked again, so that the module's state
        // covers all of them.
        return Box::pin(run_once(p, conn, staging, store, clock, cancel, true, true, out)).await;
    }
    Ok((conn, RunOutcome::Done { wait }))
}

/// Records a check's outcome for each file in one transaction; returns a line per file for the
/// output.
#[expect(
    clippy::too_many_arguments,
    reason = "persists a completed check's files, timestamps, cooldown, route, and nudge sequence in one transaction"
)]
fn record(
    conn: &mut rusqlite::Connection,
    files: &[(String, FeedFormat)],
    added: &[(String, FeedFormat)],
    files_dir: Option<&Path>,
    result: &mut Result<ProviderCheck, CheckError>,
    started: Timestamp,
    finished: Timestamp,
    seen_nudge_seq: i64,
    receives_sqs_messages: bool,
    incomplete: bool,
    cancelled: bool,
    cooldown_until: Option<Timestamp>,
    route: &str,
    patterns: &str,
) -> Result<Vec<String>> {
    let tx = db::write_tx(conn)?;
    let mut lines = Vec::new();
    let mut failed = false;
    let run = |file, outcome| base_run(file, route, started, finished, outcome);
    for (file, format) in files.iter().chain(added) {
        db::ensure_file(&tx, file, *format)?;
        db::set_current(&tx, file)?;
    }
    lines.extend(added.iter().map(|(file, _)| format!("{file}: found")));
    match result {
        Err(e) => {
            failed = true;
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
            db::set_provider(&tx, &check.state, patterns, started)?;
            for (file, format) in files {
                let outcome = Provider::outcome(check, file).and_then(|o| keep(files_dir, file, o));
                match outcome {
                    Ok(CheckOutcome::Changed {
                        updated_at,
                        version,
                        state,
                        file: staged,
                        bytes,
                        ..
                    }) => {
                        let same = db::last_run(&tx, file)?.is_some_and(|last| last.version == version);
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
                        // The version already held, downloaded again.
                        let outcome = if same && new == 0 { "unchanged" } else { "changed" };
                        db::add_run(
                            &tx,
                            &db::Run {
                                version: Some(&version),
                                bytes,
                                lines: Some(n),
                                ..run(file, outcome)
                            },
                        )?;
                        lines.push(format!(
                            "{file}: {outcome}, {n} lines ({new} new), version {version}"
                        ));
                        drop(staged);
                    }
                    Ok(CheckOutcome::Unchanged { state, bytes, .. }) => {
                        db::record_unchanged(&tx, file, started)?;
                        set_state(&tx, file, state)?;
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
                        if !matches!(e, CheckError::Missing | CheckError::NothingDownloaded) {
                            failed = true;
                        }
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
    if incomplete {
        failed = true;
    }
    // Modules opting into `receives_sqs_messages()` consume their snapshotted SQS payloads only on
    // clean completion so transient failures, 429 cooldowns, partial file failures, and incomplete
    // listings retry with the same payloads. Other modules keep the pending nudge only if shutdown
    // interrupted a file mid-check. The messages may be about the files found, which only the next check
    // downloads.
    let consume_sqs = if !added.is_empty() {
        false
    } else if receives_sqs_messages {
        !cancelled && !failed
    } else {
        !cancelled || !failed
    };
    db::finish_check(&tx, started, seen_nudge_seq, consume_sqs, failed, cooldown_until)?;
    tx.commit()?;
    Ok(lines)
}

/// Saves a changed file to the files directory, when there is one.
fn keep(dir: Option<&Path>, file: &str, outcome: CheckOutcome) -> Result<CheckOutcome, CheckError> {
    if let (Some(dir), CheckOutcome::Changed { file: staged, .. }) = (dir, &outcome) {
        save(dir, file, staged.path()).context("cannot write it to the files directory")?;
    }
    Ok(outcome)
}

/// Replaces the module's state for an unchanged `file`, when the check gave one.
fn set_state(tx: &rusqlite::Transaction<'_>, file: &str, state: Option<Value>) -> Result<()> {
    if let Some(state) = state
        && let Some(mut last) = db::last_run(tx, file)?
    {
        last.state = state;
        db::set_last_run(tx, file, &last)?;
    }
    Ok(())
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
        CheckError::NothingDownloaded | CheckError::OverDownloadLimit(_) | CheckError::Failed(_) => {
            ("failed", Some(error_text(e)))
        }
    }
}
