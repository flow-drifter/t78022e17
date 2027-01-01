//! Runs a plugin: a download module as a program of its own ([`picket_provider_sdk::plugin`]).
//!
//! [`Program`] starts the file once for each call. The process works in the check's scratch folder and
//! asks for all else over its stdin and stdout; what it writes to stderr is its log. The answers come
//! from the check's own [`Ctx`], so a plugin gets just what a built-in module gets.
//!
//! A plugin is trusted, but it may be wrong. It is limited in memory ([`MEMORY`]) and in what it can send
//! at once, its results are checked as they arrive, and when it ends in any other way than with a result,
//! the call fails with how it ended and the last lines of its log. Dropping a call kills the process with
//! its children, and then removes the folder.

pub mod lookups;
pub mod usage;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{ExitStatus, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use futures_util::future::BoxFuture;
use futures_util::stream::{self, FuturesUnordered};
use futures_util::{FutureExt, Stream, StreamExt};
use picket_provider_sdk::plugin::messages::{
    self, Context, Head, Hello, Job, MAX_TO_HOST, MAX_TO_PLUGIN, Now, Outcome, PIECE, Question, ToHost,
    ToPlugin, When,
};
pub use picket_provider_sdk::plugin::messages::{Described, DescribedLookup, PROTOCOL};
use picket_provider_sdk::sanitize_for_message;
use picket_provider_sdk::secrets::{Redactor, redact_line, redact_resolved, remembered_in};
use rustix::process::{Pid, Resource, Rlimit, Signal, getrlimit, kill_process_group, prlimit};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use self::usage::Usage;
use crate::http::Body;
use crate::plugin::{Declined, Runner, check_module};
use crate::{
    ChangeTime, CheckError, CheckOutcome, ConfigDescription, Ctx, FileCheck, HttpError, LogEnd,
    ProviderCheck, Scratch, StagedFile,
};

/// The most private memory of a plugin's process.
pub const MEMORY: u64 = 512 << 20;
/// When memory runs out, the kernel ends a plugin first: this counts as if it used all the memory there is.
const OOM_SCORE: &str = "1000";
/// How long a plugin takes at most until its first message, on a busy machine too.
const START: Duration = Duration::from_secs(20);
/// How long the description of a module takes at most, its start included.
const DESCRIBE: Duration = Duration::from_secs(20);
/// The time between two looks at what a run uses.
const LOOK: Duration = Duration::from_secs(1);
/// How long to wait for the last lines of the log of a plugin that has ended.
const LAST_LINES: Duration = Duration::from_secs(1);
/// Descriptions of one plugin at once. The checks are limited by their slots.
const DESCRIPTIONS: usize = 4;
/// The most questions that a module may have open at once, answers that it hasn't read to the end
/// included. Together they may have as many bytes as one message.
const MAX_OPEN: usize = 256;

/// The lines that one run adds to the host's log in a minute, and the last ones after those that its errors can
/// need.
const LOGGED_LINES: usize = 100;
const LAST_OF_MANY: usize = 100;
/// The longest line that is read. It is cut to `SHOWN` after secrets are removed from it.
const MAX_LINE: usize = 64 << 10;
const SHOWN: usize = 500;
/// The longest error of a check. Core records 500 characters.
const MAX_ERROR: usize = 2000;

/// What a plugin says it is.
pub enum AnyModule {
    Download(Described),
    Lookup(DescribedLookup),
}

/// A plugin's file.
#[derive(Clone)]
pub struct Program {
    path: PathBuf,
    check: Option<Arc<Check>>,
    log: Option<Arc<Log>>,
    usage: Arc<OnceLock<Arc<Usage>>>,
    descriptions: Arc<Semaphore>,
}

type Check = dyn Fn() -> Result<(), String> + Send + Sync;
/// Takes the lines that a plugin writes.
pub type Log = dyn Fn(LogLine<'_>) + Send + Sync;

/// A line that a plugin wrote, without secrets.
#[derive(Clone, Copy, Debug)]
pub struct LogLine<'a> {
    /// Whose check wrote it; empty for a description, and for lookups.
    pub provider: &'a str,
    pub text: &'a str,
    /// It can hold a name that somebody looked up.
    pub names: bool,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Program {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        // The process starts in another folder.
        let path = path.into();
        Self {
            path: std::path::absolute(&path).unwrap_or(path),
            check: None,
            log: None,
            usage: Arc::default(),
            descriptions: Arc::new(Semaphore::new(DESCRIPTIONS)),
        }
    }

    /// Has `check` look at the file before each start, on a thread that may block. It can refuse the start.
    pub fn checked_by(self, check: impl Fn() -> Result<(), String> + Send + Sync + 'static) -> Self {
        Self {
            check: Some(Arc::new(check)),
            ..self
        }
    }

    /// Gives `log` what the plugin writes. Otherwise it goes to the host's own log, names that people looked up
    /// only at the level `debug`.
    pub fn logged_by(self, log: Arc<Log>) -> Self {
        Self {
            log: Some(log),
            ..self
        }
    }

    /// Counts in `usage` what the processes use that it starts from now on, also with its copies.
    pub fn count_in(&self, usage: Arc<Usage>) {
        // It is counted already, in the same place.
        self.usage.set(usage).ok();
    }

    /// Starts the plugin and has it describe its module. The error is a sentence that says why it can't
    /// run.
    pub async fn describe_module(&self) -> Result<Described, String> {
        match self.describe_any().await? {
            AnyModule::Download(d) => Ok(d),
            AnyModule::Lookup(_) => Err("the plugin has a lookup module".into()),
        }
    }

    /// [`Self::describe_module`] for either kind of module.
    pub async fn describe_any(&self) -> Result<AnyModule, String> {
        let described = tokio::time::timeout(DESCRIBE, self.describe_by(Job::DescribeModule)).await;
        match described.map_err(|_| "the plugin didn't describe its module in time")?? {
            Outcome::Module(d) => {
                check_module(&d.module)?;
                check_version(&d.version)?;
                Ok(AnyModule::Download(d))
            }
            Outcome::LookupModule(d) => {
                picket_provider_sdk::check_module_id(&d.module.id)?;
                check_version(&d.version)?;
                Ok(AnyModule::Lookup(d))
            }
            _ => Err(OTHER_RESULT.into()),
        }
    }

    async fn describe_by(&self, job: Job) -> Result<Outcome, String> {
        let _place = self.descriptions.acquire().await.map_err(|e| e.to_string())?;
        let place = Place {
            // One rule for all lines of a lookup plugin.
            names: matches!(job, Job::DescribeSettings { .. }),
            ..Place::default()
        };
        self.run(None, place, job).await
    }

    /// Runs `job`, answering what the plugin asks meanwhile from the check's context `ctx`.
    async fn run(&self, ctx: Option<&Ctx>, place: Place, job: Job) -> Result<Outcome, String> {
        let program = self.clone();
        // The kernel reads the file from the disk before the program begins.
        let start = tokio::task::spawn_blocking(move || Process::start(&program, place));
        let mut process = start.await.map_err(|e| e.to_string())??;
        match process.serve(ctx, job).await {
            Ok(outcome) => Ok(outcome),
            Err(end) => Err(process.why(end).await),
        }
    }

    /// Runs `job` for the check of `ctx`.
    async fn run_for(
        &self,
        ctx: &Ctx,
        config: &Value,
        job: impl FnOnce(Context, Value) -> Job,
    ) -> Result<Outcome, CheckError> {
        let secrets = remembered_in(config);
        let place = Place {
            provider: ctx.provider_id.clone(),
            scratch: Some(ctx.scratch_dir().await?.clone()),
            log_end: ctx.log_end().clone(),
            ..Place::default()
        };
        place.secrets.add(&secrets);
        let context = Context {
            provider: ctx.provider_id.clone(),
            max_download: ctx.max_download,
            now: ctx.now,
            last_ok: ctx.last_ok,
            new_files: ctx.new_files().map(|n| n.most),
            sqs: ctx.sqs().cloned(),
            secrets,
        };
        let job = job(context, config.clone());
        tokio::select! {
            biased;
            () = ctx.cancel.cancelled() => Err(HttpError::Cancelled.into()),
            outcome = self.run(Some(ctx), place, job) => {
                outcome.map_err(|why| CheckError::Failed(anyhow::Error::msg(why)))
            }
        }
    }
}

/// The longest version of a plugin.
const MAX_VERSION: usize = 64;

fn check_version(version: &str) -> Result<(), String> {
    if version.len() > MAX_VERSION || version.chars().any(char::is_control) {
        return Err(format!(
            "the plugin's version has more than {MAX_VERSION} characters"
        ));
    }
    Ok(())
}

const OTHER_RESULT: &str = "the plugin gave the result of another job";

#[async_trait::async_trait]
impl Runner for Program {
    async fn describe(&self, config: &Value) -> Result<ConfigDescription, Declined> {
        let config = config.clone();
        match self.describe_by(Job::DescribeConfig { config }).await {
            Ok(Outcome::Config(described)) => described.map_err(Declined::Refused),
            Ok(_) => Err(Declined::Unanswered(OTHER_RESULT.into())),
            Err(why) => Err(Declined::Unanswered(why)),
        }
    }

    async fn check(
        &self,
        ctx: &Ctx,
        config: &Value,
        state: Option<&Value>,
        feeds: &[FileCheck],
        select: &[String],
    ) -> Result<ProviderCheck, CheckError> {
        let job = |ctx, config| Job::Check {
            ctx,
            config,
            state: state.cloned(),
            feeds: feeds.to_vec(),
            select: select.to_vec(),
        };
        let Outcome::Check { check, incomplete } = self.run_for(ctx, config, job).await? else {
            return Err(CheckError::Failed(anyhow::Error::msg(OTHER_RESULT)));
        };
        if let Some(why) = incomplete {
            ctx.listing_incomplete(why);
        }
        accept(check.map_err(shortened)?, ctx, feeds)
            .await
            .map_err(|e| CheckError::Failed(anyhow::anyhow!("the plugin's result has {e}")))
    }

    async fn history(&self, ctx: &Ctx, config: &Value, file: &str) -> anyhow::Result<Vec<ChangeTime>> {
        let job = |ctx, config| Job::History {
            ctx,
            config,
            file: file.to_owned(),
        };
        match self.run_for(ctx, config, job).await.map_err(error)? {
            Outcome::History(times) => times.map_err(error),
            _ => Err(anyhow::Error::msg(OTHER_RESULT)),
        }
    }

    async fn maintain(&self, ctx: &Ctx, config: &Value, task: &str) -> anyhow::Result<()> {
        let job = |ctx, config| Job::Maintain {
            ctx,
            config,
            task: task.to_owned(),
        };
        match self.run_for(ctx, config, job).await.map_err(error)? {
            Outcome::Maintain(done) => done.map_err(error),
            _ => Err(anyhow::Error::msg(OTHER_RESULT)),
        }
    }
}

/// A text of a plugin's, at most [`MAX_ERROR`] long.
fn short(text: String) -> String {
    if text.len() <= MAX_ERROR {
        return text;
    }
    // Secrets go first: a cut could leave a part of one.
    sanitize_for_message(&redact_resolved(&text), MAX_ERROR)
}

/// The error of a whole check, at most [`MAX_ERROR`] long: Core copies it for each feed.
fn shortened(e: CheckError) -> CheckError {
    match e {
        CheckError::Failed(e) => CheckError::Failed(anyhow::Error::msg(short(format!("{e:#}")))),
        CheckError::RouteUnavailable(why) => CheckError::RouteUnavailable(short(why)),
        other => other,
    }
}

/// A [`CheckError`] as the other calls return it.
fn error(e: CheckError) -> anyhow::Error {
    match shortened(e) {
        CheckError::Failed(e) => e,
        other => other.into(),
    }
}

/// Checks a result and makes its lists the host's own.
async fn accept(check: ProviderCheck, ctx: &Ctx, feeds: &[FileCheck]) -> Result<ProviderCheck, String> {
    let asked: HashSet<&str> = feeds.iter().map(|f| f.file.as_str()).collect();
    let (mut seen, mut new) = (HashSet::new(), 0);
    // A module can give one list to several files.
    let mut taken: HashMap<PathBuf, StagedFile> = HashMap::new();
    let mut files = Vec::with_capacity(check.files.len());
    for (file, outcome) in check.files {
        if !seen.insert(file.clone()) {
            return Err(format!("the file {file:?} twice"));
        }
        if !asked.contains(file.as_str()) {
            let Some(n) = ctx.new_files().filter(|n| (n.wanted)(&file)) else {
                return Err(format!("the file {file:?}, which nobody asked for"));
            };
            new += 1;
            if new > n.most {
                return Err(format!("more new files than the {} that Picket takes", n.most));
            }
        }
        let outcome = match outcome {
            Ok(CheckOutcome::Changed {
                updated_at,
                version,
                state,
                change_times,
                file: list,
                bytes,
                method,
            }) => {
                let name = list.path().to_owned();
                let list = match taken.get(&name) {
                    Some(list) => list.linked(ctx).await?,
                    None => list.take_over(ctx).await?,
                };
                // Only its name: `files` has the list itself.
                taken.insert(name, list.clone());
                Ok(CheckOutcome::Changed {
                    updated_at,
                    version,
                    state,
                    change_times,
                    file: list,
                    bytes,
                    method,
                })
            }
            other => other,
        };
        files.push((file, outcome));
    }
    Ok(ProviderCheck { files, ..check })
}

/// Why a process gave no result.
enum End {
    /// Its output ended.
    Itself,
    /// The host won't go on with it: a sentence.
    Refused(String),
}

impl From<io::Error> for End {
    fn from(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::UnexpectedEof => Self::Itself,
            // It can quote what the plugin sent.
            _ => Self::Refused(format!(
                "the plugin sent {}",
                sanitize_for_message(&redact_resolved(&e.to_string()), SHOWN)
            )),
        }
    }
}

/// What a process has of the check that it runs for. A description has nothing.
#[derive(Default)]
struct Place {
    provider: String,
    /// Its working directory.
    scratch: Option<Scratch>,
    secrets: Secrets,
    log_end: LogEnd,
    /// [`LogLine::names`].
    names: bool,
}

/// Those of the configurations, whatever else the host has resolved since ([`redact_resolved`]).
#[derive(Clone, Default)]
struct Secrets(Arc<Mutex<(BTreeMap<String, String>, Redactor)>>);

impl Secrets {
    fn add(&self, secrets: &BTreeMap<String, String>) {
        let mut known = lock(&self.0);
        known.0.extend(secrets.clone());
        known.1 = Redactor::new(known.0.clone().into_iter().collect());
    }

    fn redact(&self, text: &str) -> String {
        lock(&self.0).1.redact(text)
    }
}

/// A started plugin. Dropping it kills it with its children.
struct Process {
    child: Option<Child>,
    /// Of the process, which leads a group of its own.
    group: Pid,
    input: ChildStdin,
    output: Option<BufReader<ChildStdout>>,
    /// Reads its log, which ends with it.
    log: JoinHandle<()>,
    log_end: LogEnd,
    scratch: Option<Scratch>,
    /// [`oom_kills`] at its start.
    oom_kills: Option<u64>,
    /// Until the last look at it.
    usage: Option<Arc<Usage>>,
}

impl Process {
    /// It blocks.
    fn start(program: &Program, mut place: Place) -> Result<Self, String> {
        if let Some(check) = &program.check {
            check()?;
        }
        let mut command = Command::new(&program.path);
        command
            .env_clear()
            // Each arena takes address space of its own.
            .env("MALLOC_ARENA_MAX", "2")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .kill_on_drop(true);
        let dir = match &place.scratch {
            Some(scratch) => std::path::absolute(scratch.path()).map_err(|e| e.to_string())?,
            None => "/".into(),
        };
        if place.scratch.is_some() {
            command.env("TMPDIR", &dir);
        }
        command.current_dir(dir);
        let oom_kills = oom_kills();
        let mut child = spawn(&mut command).map_err(|e| cannot_start(program, &e))?;
        let pipes = (child.stdin.take(), child.stdout.take(), child.stderr.take());
        let group = child.id().and_then(|id| Pid::from_raw(id.try_into().ok()?));
        let ((Some(input), Some(output), Some(log)), Some(group)) = (pipes, group) else {
            return Err("the plugin has no pipes".into());
        };
        let usage = program.usage.get().cloned();
        if let Some(usage) = &usage {
            usage.began(group.as_raw_nonzero().get());
        }
        let process = Self {
            usage,
            child: Some(child),
            group,
            input,
            output: Some(BufReader::new(output)),
            log_end: place.log_end.clone(),
            scratch: place.scratch.take(),
            log: tokio::spawn(keep_log(log, program.log.clone(), place)),
            oom_kills,
        };
        limit(group).map_err(|e| format!("the plugin's limits can't be set: {e}"))?;
        Ok(process)
    }

    /// Waits for its first message and gives it its job. Returns its output, where the rest comes.
    async fn greet(&mut self, job: Job) -> Result<BufReader<ChildStdout>, End> {
        let Some(mut output) = self.output.take() else {
            return Err(End::Itself);
        };
        let hello = tokio::time::timeout(START, read::<Hello>(&mut output, 4096)).await;
        match hello {
            Err(_) => return Err(End::Refused("the plugin said nothing after its start".into())),
            Ok(Err(e)) => {
                return Err(match e.into() {
                    End::Itself => End::Itself,
                    End::Refused(_) => End::Refused("the file isn't a Picket plugin".into()),
                });
            }
            Ok(Ok((hello, ..))) if hello.picket_plugin != PROTOCOL => {
                return Err(End::Refused(format!(
                    "the plugin was built for version {} of Picket's plugin protocol, and this Picket has \
                     version {PROTOCOL}: build it again with this Picket's SDK",
                    hello.picket_plugin
                )));
            }
            Ok(Ok(_)) => {}
        }
        // Whatever it does with its job, it can have ended before the next look, and its memory with it.
        self.look();
        self.write(&ToPlugin::Job(Box::new(job)), &[]).await?;
        Ok(output)
    }

    fn look(&self) {
        if let Some(usage) = &self.usage {
            usage.look(self.group.as_raw_nonzero().get());
        }
    }

    /// Gives the process its job and answers its questions until it is done.
    async fn serve(&mut self, ctx: Option<&Ctx>, job: Job) -> Result<Outcome, End> {
        let output = self.greet(job).await?;
        let questions = Questions {
            ctx,
            open: Mutex::default(),
        };
        // Its state is in the stream, so waiting for something else meanwhile loses nothing.
        let mut messages = std::pin::pin!(messages_of(output));
        let mut answers = FuturesUnordered::<BoxFuture<'_, (usize, Answer)>>::new();
        let mut held = 0;
        let mut look_at = tokio::time::Instant::now() + LOOK;
        loop {
            let message = tokio::select! {
                () = tokio::time::sleep_until(look_at), if self.usage.is_some() => {
                    self.look();
                    look_at = tokio::time::Instant::now() + LOOK;
                    continue;
                }
                Some((size, answer)) = answers.next(), if !answers.is_empty() => {
                    held -= size;
                    if let Some((id, answer, bytes)) = answer {
                        self.write(&ToPlugin::Answer { id, answer }, &bytes).await?;
                    }
                    continue;
                }
                message = messages.next() => message.unwrap_or(Err(io::ErrorKind::UnexpectedEof.into()))?,
            };
            match message {
                (ToHost::Ask { id, question }, bytes, size) => {
                    if answers.len().max(lock(&questions.open).len()) >= MAX_OPEN {
                        return Err(End::Refused(format!(
                            "the plugin asked for more than {MAX_OPEN} things at once"
                        )));
                    }
                    held += size;
                    if held > MAX_TO_HOST {
                        return Err(End::Refused(format!(
                            "the plugin sent more than {} MiB of questions at once",
                            MAX_TO_HOST >> 20
                        )));
                    }
                    answers.push(Box::pin(
                        questions.answer(id, question, bytes).map(move |a| (size, a)),
                    ));
                }
                (ToHost::Over { id }, ..) => {
                    if let Some(open) = lock(&questions.open).remove(&id) {
                        open.over.cancel();
                    }
                }
                (ToHost::Done(outcome), ..) => return Ok(*outcome),
                (ToHost::Found { .. } | ToHost::Alive, ..) => {
                    return Err(End::Refused(OTHER_RESULT.into()));
                }
            }
        }
    }

    async fn write(&mut self, message: &impl Serialize, bytes: &[u8]) -> io::Result<()> {
        let frame = messages::frame(message, bytes)?;
        if frame.len() > MAX_TO_PLUGIN {
            return Err(io::Error::other("a question whose answer is too large"));
        }
        match self.input.write_all(&frame).await {
            // It has ended. What it sent before, which can be its result, is still to be read.
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
            written => written,
        }
    }

    fn kill(&mut self) {
        if let Some(usage) = self.usage.take() {
            usage.ends(self.group.as_raw_nonzero().get());
        }
        // Once the process was waited for, its number can be another's.
        if self.child.as_ref().is_some_and(|c| c.id().is_some())
            && let Err(e) = kill_process_group(self.group, Signal::KILL)
        {
            tracing::warn!(error = %e, "cannot end a plugin");
        }
    }

    /// Why there is no result, as a sentence with the last lines of the log.
    async fn why(self, end: End) -> String {
        let (why, log) = self.why_and_log(end).await;
        why + &log
    }

    async fn why_and_log(mut self, end: End) -> (String, String) {
        // Before the wait, for what it started and left behind. How a process ended by itself stays.
        self.kill();
        let status = match self.child.as_mut() {
            Some(child) => child.wait().await.ok(),
            None => None,
        };
        // Without its last lines the error says less.
        tokio::time::timeout(LAST_LINES, &mut self.log).await.ok();
        let why = match end {
            End::Refused(why) => why,
            End::Itself => ended(status, &self.log_end, self.oom_kills),
        };
        (why, self.log_end.to_string())
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        self.kill();
        // The folder goes after the process, which could still write to it.
        if let (Some(mut child), Ok(runtime)) = (self.child.take(), tokio::runtime::Handle::try_current()) {
            let scratch = self.scratch.take();
            runtime.spawn(async move {
                if let Err(e) = child.wait().await {
                    tracing::warn!(error = %e, "cannot wait for a plugin's end");
                }
                drop(scratch);
            });
        }
    }
}

fn spawn(command: &mut Command) -> io::Result<Child> {
    let mut tries = 0;
    loop {
        match command.spawn() {
            // A file that was just written: another plugin, started in that moment, has it open for the
            // instant until its own program runs.
            Err(e) if e.kind() == io::ErrorKind::ExecutableFileBusy && tries < 10 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            started => return started,
        }
    }
}

/// Limits the process `pid`. It gets no secret before this.
fn limit(pid: Pid) -> io::Result<()> {
    for (resource, most) in [
        (Resource::Data, MEMORY),
        // A crash must not write secrets to a file. With 0 the memory still goes to a `core_pattern` that is
        // a program; 1 is the kernel's special case that stops this too.
        (Resource::Core, 1),
    ] {
        // A limit that Core has itself can't be raised. With no dump allowed at all, a program in
        // `core_pattern` gets a plugin's memory as it gets Core's.
        let most = getrlimit(resource).maximum.map_or(most, |max| max.min(most));
        let limit = Rlimit {
            current: Some(most),
            maximum: Some(most),
        };
        match prlimit(Some(pid), resource, limit) {
            // It has ended: its output says so.
            Ok(_) | Err(rustix::io::Errno::SRCH) => {}
            Err(e) => return Err(e.into()),
        }
    }
    if let Err(e) = std::fs::write(format!("/proc/{}/oom_score_adj", pid.as_raw_nonzero()), OOM_SCORE) {
        tracing::debug!(error = %e, "a plugin isn't first when memory runs out");
    }
    Ok(())
}

fn cannot_start(program: &Program, e: &io::Error) -> String {
    // ENOEXEC
    const NOT_A_PROGRAM: i32 = 8;
    if e.raw_os_error() == Some(NOT_A_PROGRAM) {
        return "the plugin isn't a program for this machine's processor".into();
    }
    let executable = std::fs::metadata(&program.path).is_ok_and(|m| m.permissions().mode() & 0o100 != 0);
    if e.kind() == io::ErrorKind::PermissionDenied && executable {
        return "the plugin can't be started: the disk with Picket's data allows no programs (it is mounted \
                with noexec)"
            .into();
    }
    format!("the plugin can't be started: {e}")
}

/// How often the system has ended a process because memory ran out, since it started.
fn oom_kills() -> Option<u64> {
    let counters = std::fs::read_to_string("/proc/vmstat").ok()?;
    let line = counters.lines().find_map(|l| l.strip_prefix("oom_kill "))?;
    line.trim().parse().ok()
}

/// How a process ended by itself.
fn ended(status: Option<ExitStatus>, log: &LogEnd, oom_kills_before: Option<u64>) -> String {
    let Some(status) = status else {
        return "the plugin ended without a result".into();
    };
    // What Rust says when an allocation fails.
    let refused_memory = log.any(|l| l.starts_with("memory allocation of "));
    match (status.signal(), status.code()) {
        (Some(_), _) if refused_memory => {
            format!("the plugin used more than {} MiB of memory", MEMORY >> 20)
        }
        (Some(9), _) if oom_kills() > oom_kills_before => {
            "the system ran out of memory and ended the plugin".into()
        }
        (Some(9), _) => "the plugin was killed".into(),
        (Some(signal), _) => format!("the plugin crashed (signal {signal})"),
        // Rust's code for it.
        (None, Some(101)) => "the plugin panicked".into(),
        (None, _) => format!("the plugin ended without a result ({status})"),
    }
}

/// The next frame's header and bytes, and its size.
async fn read<T: DeserializeOwned>(
    from: &mut BufReader<ChildStdout>,
    max: usize,
) -> io::Result<(T, Bytes, usize)> {
    let mut start = [0; 8];
    from.read_exact(&mut start).await?;
    let (head, rest) = messages::lengths(start, max)?;
    // It grows with what arrives: a length alone reserves nothing.
    let mut frame = Vec::new();
    if from.take((head + rest) as u64).read_to_end(&mut frame).await? < head + rest {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    let size = frame.len();
    let (header, bytes) = messages::parse(frame, head)?;
    Ok((header, bytes, size))
}

/// What the plugin sends, until its output ends or something in it isn't a message.
fn messages_of(output: BufReader<ChildStdout>) -> impl Stream<Item = io::Result<(ToHost, Bytes, usize)>> {
    stream::unfold(output, |mut output| async move {
        Some((read(&mut output, MAX_TO_HOST).await, output))
    })
}

/// A request, a wait or a download that the plugin hasn't ended yet.
struct Open {
    over: CancellationToken,
    body: Option<Arc<tokio::sync::Mutex<Pieces>>>,
}

/// Answers a plugin's questions from its check's context.
struct Questions<'a> {
    ctx: Option<&'a Ctx>,
    open: Mutex<HashMap<u64, Open>>,
}

type Answer = Option<(u64, Value, Bytes)>;

impl Questions<'_> {
    /// The answer to the question `id`. `None`: nobody waits for one.
    fn answer(&self, id: u64, question: Question, bytes: Bytes) -> impl Future<Output = Answer> {
        let over = CancellationToken::new();
        // Before the next message is read, which can end it.
        if matches!(
            question,
            Question::Http(_) | Question::Waiting | Question::Downloading
        ) {
            let over = over.clone();
            lock(&self.open).insert(id, Open { over, body: None });
        }
        async move {
            let mut piece = Bytes::new();
            // It can't ask before it has a context, so this is a fault of its own.
            let ctx = self.ctx?;
            let answer = match question {
                Question::Http(request) => {
                    let sent = match request.with_body(bytes) {
                        Some(request) => ctx.http.send(request),
                        None => return None,
                    };
                    let answer = tokio::select! {
                        () = over.cancelled() => return None,
                        answer = sent => answer,
                    };
                    json(&answer.map(|resp| {
                        let head = Head::of(&resp);
                        if let Some(open) = lock(&self.open).get_mut(&id) {
                            open.body = Some(Arc::new(tokio::sync::Mutex::new(Pieces::of(resp.body))));
                        }
                        head
                    }))
                }
                Question::More { of } => {
                    let (over, body) = {
                        let open = lock(&self.open);
                        let open = open.get(&of)?;
                        (open.over.clone(), open.body.clone()?)
                    };
                    let mut body = body.lock().await;
                    let next = tokio::select! {
                        () = over.cancelled() => return None,
                        next = body.next() => next,
                    };
                    let more: Result<bool, HttpError> = next.transpose().map(|next| {
                        let more = next.is_some();
                        piece = next.unwrap_or_default();
                        more
                    });
                    json(&more)
                }
                Question::Held => json(&When(ctx.cooldown())),
                Question::Pause(until) => json(&ctx.note_cooldown(until)),
                Question::Now => json(&Now {
                    now: ctx.clock().now(),
                    synced: ctx.clock().synced(),
                }),
                Question::Wanted(file) => json(&ctx.new_files().is_some_and(|n| (n.wanted)(&file))),
                Question::Room(more) => {
                    let room = ctx.room().cloned();
                    let asked = tokio::task::spawn_blocking(move || room.map_or(Ok(()), |room| room(more)));
                    let refused = asked.await.map_err(io::Error::other).and_then(|r| r).err();
                    json(&refused.map(|e| e.to_string()))
                }
                Question::ScratchGiven => json(&ctx.note_scratch()),
                Question::Waiting => json(&ctx.waiting(over.cancelled()).await),
                Question::Downloading => json(&ctx.downloading(over.cancelled()).await),
                Question::Secret(name) => json(&ctx.store().secret(&name).await),
                Question::SecretNames => json(&ctx.store().secret_names().await),
                Question::PutSecret(name, value, expect) => {
                    json(&ctx.store().put_secret(&name, &value, expect).await)
                }
                Question::DeleteSecret(name, expect) => json(&ctx.store().delete_secret(&name, expect).await),
                Question::Tasks => json(&ctx.store().tasks().await),
                Question::Schedule(name, schedule) => json(&ctx.store().schedule(&name, schedule).await),
                Question::CancelTask(name) => json(&ctx.store().cancel(&name).await),
                // A check has no lookup provider.
                Question::LookupHttp { .. } | Question::Dns { .. } => {
                    return None;
                }
            };
            Some((id, answer, piece))
        }
    }
}

/// The plugin ends at an answer that isn't of the type it expects, so a failure isn't lost.
fn json(answer: &impl Serialize) -> Value {
    serde_json::to_value(answer).unwrap_or_default()
}

/// A body in pieces of up to [`PIECE`] bytes.
struct Pieces {
    body: stream::Fuse<Body>,
    /// What came with the last piece and didn't fit in.
    rest: Bytes,
    failed: Option<HttpError>,
}

impl Pieces {
    fn of(body: Body) -> Self {
        Self {
            body: body.fuse(),
            rest: Bytes::new(),
            failed: None,
        }
    }

    async fn next(&mut self) -> Option<Result<Bytes, HttpError>> {
        let mut piece = std::mem::take(&mut self.rest);
        if piece.is_empty() {
            if let Some(e) = self.failed.take() {
                return Some(Err(e));
            }
            piece = match self.body.next().await? {
                Ok(chunk) => chunk,
                Err(e) => return Some(Err(e)),
            };
        }
        // What has arrived by now goes along: each piece costs a question.
        if piece.len() < PIECE && self.failed.is_none() {
            let mut all = BytesMut::from(piece);
            while all.len() < PIECE
                && let Some(Some(chunk)) = self.body.next().now_or_never()
            {
                match chunk {
                    Ok(chunk) => all.extend_from_slice(&chunk),
                    Err(e) => {
                        self.failed = Some(e);
                        break;
                    }
                }
            }
            piece = all.freeze();
        }
        self.rest = piece.split_off(piece.len().min(PIECE));
        Some(Ok(piece))
    }
}

/// Reads a plugin's log to its end: its first lines of each minute into the host's log, and all, for the errors,
/// into the check's.
async fn keep_log(from: ChildStderr, to: Option<Arc<Log>>, place: Place) {
    let mut from = BufReader::new(from);
    let provider = place.provider;
    let keep = |line: &[u8]| {
        // Secrets go first: a cut could leave a part of one.
        let line = redact_line(&place.secrets.redact(&String::from_utf8_lossy(line)));
        let line = sanitize_for_message(line.trim_end(), SHOWN);
        place.log_end.push(line.clone());
        line
    };
    let names = place.names;
    let log = |text: &str| match &to {
        Some(log) => log(LogLine {
            provider: &provider,
            text,
            names,
        }),
        None if names => tracing::debug!(%provider, "plugin: {text}"),
        None => tracing::info!(%provider, "plugin: {text}"),
    };
    // After the first lines of each minute only the last ones count. Removing secrets from all that a plugin
    // prints without end would keep a thread busy.
    let (mut logged, mut since) = (0, tokio::time::Instant::now());
    let mut later = VecDeque::<Vec<u8>>::new();
    while let Some(line) = next_line(&mut from).await {
        if line.trim_ascii().is_empty() {
            continue;
        }
        if since.elapsed() >= Duration::from_secs(60) {
            (logged, since) = (0, tokio::time::Instant::now());
            for line in later.drain(..) {
                keep(&line);
            }
        }
        if logged < LOGGED_LINES {
            logged += 1;
            log(&keep(&line));
        } else {
            if later.is_empty() {
                log("(more lines, which aren't logged)");
            }
            push(&mut later, line, LAST_OF_MANY);
        }
    }
    for line in later {
        keep(&line);
    }
}

/// The next line, or a note in place of one that is longer than [`MAX_LINE`].
async fn next_line(from: &mut BufReader<ChildStderr>) -> Option<Vec<u8>> {
    let mut whole = true;
    loop {
        let mut line = Vec::new();
        let mut part = from.take(MAX_LINE as u64);
        let read = part.read_until(b'\n', &mut line).await.unwrap_or(0);
        let ends = read < MAX_LINE || line.ends_with(b"\n");
        match (whole, ends) {
            (true, true) => return (read > 0).then_some(line),
            (false, true) => {
                return Some(format!("(a line over {} KiB is left out)", MAX_LINE >> 10).into_bytes());
            }
            (_, false) => whole = false,
        }
    }
}

/// Adds `line` as the newest of at most `most`.
fn push<T>(lines: &mut VecDeque<T>, line: T, most: usize) {
    lines.push_back(line);
    if lines.len() > most {
        lines.pop_front();
    }
}
