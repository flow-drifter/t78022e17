//! A download module as a program of its own (a plugin), which a host runs beside itself: [`main`] is
//! all that the program needs. The module's code is the same as when it is linked.
//!
//! The host starts the program once for each check, reading of a file's history, maintenance task or
//! description, and ends it afterwards. What a module gets from its [`Ctx`] (requests, the clock, slots,
//! pauses, the provider's store, room on the disk) are questions to the host over a pair of pipes
//! ([`messages`]). Files are written here, in the check's scratch folder, and handed over by name.

mod lookups;
pub mod messages;

use std::collections::HashMap;
use std::fs::File;
use std::io::{IsTerminal, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};

use bytes::Bytes;
use futures_util::future::BoxFuture;
use futures_util::stream;
use jiff::Timestamp;
use rustix::process::{Signal, kill_current_process_group};
use rustix::thread::{CapabilitySet, CapabilitySets, set_capabilities};
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use crate::Clock;
use crate::download::store::{Expect, Schedule, Secret, Store, StoreError, Task};
use crate::download::{
    CheckError, ConfigDescription, CooldownGate, Ctx, DownloadModule, HttpClient, HttpError,
    ModuleDescription, NewFiles, Req, Resp, WaitSlot,
};
use crate::lookup::{self, LookupModule};
use crate::secrets::remember_values;
use messages::{
    Context, Described, DescribedLookup, Head, Hello, Job, Lookups, MAX_TO_PLUGIN, Now, Outcome, PROTOCOL,
    Question, Request, ToHost, ToPlugin, When, frame, read,
};

/// Threads for the module's asynchronous work, and the most for its blocking work: each takes 2 MiB of
/// the memory that the host allows.
const WORKERS: usize = 2;
const MAX_BLOCKING: usize = 32;
/// The exit code of a Rust program whose main thread panicked.
const PANICKED: i32 = 101;

/// The `main` of a plugin with a download module. The SDK's README shows its use, and
/// `fixtures/provider-workspace/reference-download` is a complete example.
///
/// `version` is the plugin's own: the host shows it.
///
/// What the module prints or logs with `tracing` goes to the host's log. A panic in it ends the program,
/// and with it the check.
pub fn main(module: impl DownloadModule, version: &str) -> ExitCode {
    run_program(&Module::Download(&module), version)
}

/// The `main` of a plugin with a lookup module. Unlike [`main`]'s, its program stays and answers many
/// lookups at once.
pub fn lookup_main(module: impl LookupModule + 'static, version: &str) -> ExitCode {
    run_program(&Module::Lookup(Arc::new(module)), version)
}

enum Module<'a> {
    Download(&'a dyn DownloadModule),
    Lookup(Arc<dyn LookupModule>),
}

fn run_program(module: &Module<'_>, version: &str) -> ExitCode {
    if std::io::stdin().is_terminal() {
        let id = match module {
            Module::Download(m) => m.id().to_owned(),
            Module::Lookup(m) => m.id().to_owned(),
        };
        eprintln!("This is a plugin for Picket with the module {id:?}. Picket starts it.");
        return ExitCode::FAILURE;
    }
    match serve(module, version) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            log(&e);
            ExitCode::FAILURE
        }
    }
}

fn serve(module: &Module<'_>, version: &str) -> std::io::Result<()> {
    // A host may have the right to open low ports. While this is the only thread, it goes for all.
    let none = CapabilitySet::empty();
    set_capabilities(
        None,
        CapabilitySets {
            effective: none,
            permitted: none,
            inheritable: none,
        },
    )?;
    let (mut input, output) = take_pipes()?;
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .without_time()
        .init();
    let host = Arc::new(Host {
        output: Mutex::new(output),
        next: AtomicU64::new(0),
        waiting: Arc::default(),
    });
    let (tell, told) = tokio::sync::mpsc::unbounded_channel();
    host.write(
        &Hello {
            picket_plugin: PROTOCOL,
        },
        &[],
    );
    let (ToPlugin::Job(job), _) = read(&mut input, MAX_TO_PLUGIN)? else {
        return Err(std::io::Error::other("the host began without a job"));
    };
    // A thread that only reads: an answer gets through whatever the module does with the others.
    let answers = host.clone();
    std::thread::Builder::new().spawn(move || answers.read(input, &tell))?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(match *job {
            Job::Lookups => lookups::WORKERS,
            _ => WORKERS,
        })
        .max_blocking_threads(MAX_BLOCKING)
        .enable_all()
        .build()?;
    // The program ends without dropping the runtime, which would wait for blocking work that the module left
    // behind, or the result, which would remove the finished lists: they are the host's now.
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        runtime.block_on(run(module, version, &host, *job, told))
    }));
    let code = match outcome {
        Ok(Ok(outcome)) => {
            let done = ToHost::Done(Box::new(outcome));
            host.write(&done, &[]);
            std::process::exit(0)
        }
        Ok(Err(e)) => {
            log(&e);
            1
        }
        // The panic's text is in the log by now.
        Err(_) => PANICKED,
    };
    std::process::exit(code)
}

/// The pipes to the host, taken off stdin and stdout: what a module prints goes to stderr, the log, and
/// not between two messages.
fn take_pipes() -> std::io::Result<(File, File)> {
    let input = rustix::io::fcntl_dupfd_cloexec(rustix::stdio::stdin(), 3)?;
    let output = rustix::io::fcntl_dupfd_cloexec(rustix::stdio::stdout(), 3)?;
    rustix::stdio::dup2_stdin(File::open("/dev/null")?)?;
    rustix::stdio::dup2_stdout(rustix::stdio::stderr())?;
    Ok((input.into(), output.into()))
}

async fn run(
    module: &Module<'_>,
    version: &str,
    host: &Arc<Host>,
    job: Job,
    told: UnboundedReceiver<Lookups>,
) -> std::io::Result<Outcome> {
    let failed = |e: anyhow::Error| e.downcast().unwrap_or_else(CheckError::Failed);
    let version = version.to_owned();
    Ok(match (job, module) {
        (Job::DescribeModule, Module::Download(module)) => Outcome::Module(Described {
            module: ModuleDescription::of(*module),
            version,
        }),
        (Job::DescribeModule, Module::Lookup(module)) => Outcome::LookupModule(DescribedLookup {
            module: lookup::ModuleDescription::of(module.as_ref()),
            version,
        }),
        (Job::DescribeConfig { config }, Module::Download(module)) => {
            Outcome::Config(ConfigDescription::of(*module, &config))
        }
        (Job::DescribeSettings { config }, Module::Lookup(module)) => {
            Outcome::Settings(lookup::ConfigDescription::of(module.as_ref(), &config))
        }
        (Job::Lookups, Module::Lookup(module)) => lookups::serve(module, host, told).await,
        (
            Job::Check {
                ctx,
                config,
                state,
                feeds,
                select,
            },
            Module::Download(module),
        ) => {
            let ctx = context(host, ctx)?;
            let check = module.check(&ctx, &config, state.as_ref(), &feeds, &select).await;
            Outcome::Check {
                check,
                incomplete: ctx.take_listing_incomplete(),
            }
        }
        (Job::History { ctx, config, file }, Module::Download(module)) => {
            let ctx = context(host, ctx)?;
            Outcome::History(module.history(&ctx, &config, &file).await.map_err(failed))
        }
        (Job::Maintain { ctx, config, task }, Module::Download(module)) => {
            let ctx = context(host, ctx)?;
            Outcome::Maintain(module.maintain(&ctx, &config, &task).await.map_err(failed))
        }
        _ => return Err(std::io::Error::other("a job for another kind of module")),
    })
}

/// The context of a check that the host has as `c`.
fn context(host: &Arc<Host>, c: Context) -> std::io::Result<Ctx> {
    remember_values(&c.secrets);
    let staging = std::env::current_dir()?;
    let (held, pause, room, given) = (host.clone(), host.clone(), host.clone(), host.clone());
    let mut ctx = Ctx::new(
        Arc::new(HostHttp(host.clone())),
        &c.provider,
        &staging,
        c.max_download,
        // The host ends the process instead.
        CancellationToken::new(),
    )
    .with_clock(host.clone())
    .with_now(c.now, c.last_ok)
    .with_slot(HostSlots(host.clone()))
    .with_store(host.clone())
    .with_cooldown_gate(CooldownGate {
        held: Arc::new(move || held.ask_now::<When>(Question::Held).0),
        pause: Arc::new(move |until| pause.ask_now(Question::Pause(until))),
    })
    .with_room(Arc::new(move |more| {
        match room.ask_now::<Option<String>>(Question::Room(more)) {
            Some(why) => Err(std::io::Error::new(std::io::ErrorKind::StorageFull, why)),
            None => Ok(()),
        }
    }))
    .telling_scratch(move || given.ask_now(Question::ScratchGiven));
    if let Some(most) = c.new_files {
        let host = host.clone();
        ctx = ctx.with_new_files(NewFiles {
            wanted: Arc::new(move |file| host.ask_now(Question::Wanted(file.to_owned()))),
            most,
        });
    }
    if let Some(sqs) = c.sqs {
        ctx = ctx.with_sqs(sqs);
    }
    Ok(ctx)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Writes a line to the log. `eprintln!` would panic once the host is gone, and the log with it.
fn log(line: &dyn std::fmt::Display) {
    writeln!(std::io::stderr(), "{line}").ok();
}

/// Without its host the program has nothing left to do: it ends, with all that the module started.
fn end(why: &str) -> ! {
    log(&why);
    if let Err(e) = kill_current_process_group(Signal::KILL) {
        log(&format_args!("cannot end the process group: {e}"));
    }
    std::process::exit(1)
}

/// An answer's value as the type that its question names.
fn typed<T: DeserializeOwned>(answer: Value) -> T {
    serde_json::from_value(answer).unwrap_or_else(|e| end(&format!("an answer that can't be read: {e}")))
}

type OnAnswer = Box<dyn FnOnce(Value, Bytes) + Send>;
type Waiting = Arc<Mutex<HashMap<u64, OnAnswer>>>;

/// The host behind the pipes.
struct Host {
    output: Mutex<File>,
    next: AtomicU64,
    waiting: Waiting,
}

impl Host {
    fn write(&self, message: &impl serde::Serialize, bytes: &[u8]) {
        let written = frame(message, bytes).and_then(|f| lock(&self.output).write_all(&f));
        if let Err(e) = written {
            end(&format!("cannot write to the host: {e}"));
        }
    }

    fn read(&self, mut input: File, tell: &UnboundedSender<Lookups>) -> ! {
        loop {
            match read(&mut input, MAX_TO_PLUGIN) {
                Ok((ToPlugin::Answer { id, answer }, bytes)) => {
                    let waiting = lock(&self.waiting).remove(&id);
                    if let Some(give) = waiting {
                        give(answer, bytes);
                    }
                }
                // At most as many as the host has calls under way.
                Ok((ToPlugin::Lookups(l), _)) => {
                    tell.send(l).ok();
                }
                Ok((ToPlugin::Job(_), _)) => end("the host sent a second job"),
                Err(e) => end(&format!("the host is gone: {e}")),
            }
        }
    }

    fn start(&self, question: Question, bytes: &[u8], answer: OnAnswer) -> u64 {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        lock(&self.waiting).insert(id, answer);
        self.write(&ToHost::Ask { id, question }, bytes);
        id
    }

    /// Asks with the caller's thread waiting, for the methods that aren't `async`.
    fn ask_now<T: DeserializeOwned>(&self, question: Question) -> T {
        let (tx, rx) = mpsc::channel();
        let answer = move |answer, _| {
            tx.send(answer).ok();
        };
        self.start(question, &[], Box::new(answer));
        rx.recv()
            .map_or_else(|_| end("the host doesn't answer any more"), typed)
    }

    fn ask(&self, question: Question, bytes: &[u8]) -> (u64, Answer) {
        let (tx, answer) = oneshot::channel();
        let give = move |answer, bytes| {
            tx.send((answer, bytes)).ok();
        };
        let id = self.start(question, bytes, Box::new(give));
        let waiting = self.waiting.clone();
        (id, Answer { answer, waiting, id })
    }

    /// Asks something that the host does until it is told that it is over.
    fn open(self: &Arc<Self>, question: Question, bytes: &[u8]) -> (Open, Answer) {
        let (id, answer) = self.ask(question, bytes);
        let host = self.clone();
        (Open { host, id }, answer)
    }

    async fn store<T: DeserializeOwned>(&self, question: Question) -> Result<T, StoreError> {
        self.ask(question, &[]).1.get().await.0
    }
}

struct Answer {
    answer: oneshot::Receiver<(Value, Bytes)>,
    waiting: Waiting,
    id: u64,
}

impl Drop for Answer {
    /// The host needn't answer a question that is over, and a program with lookups goes on for long.
    fn drop(&mut self) {
        lock(&self.waiting).remove(&self.id);
    }
}

impl Answer {
    async fn get<T: DeserializeOwned>(mut self) -> (T, Bytes) {
        match (&mut self.answer).await {
            Ok((answer, bytes)) => (typed(answer), bytes),
            Err(_) => end("the host doesn't answer any more"),
        }
    }
}

/// A question that the host works on until this is dropped.
struct Open {
    host: Arc<Host>,
    id: u64,
}

impl Drop for Open {
    fn drop(&mut self) {
        self.host.write(&ToHost::Over { id: self.id }, &[]);
    }
}

struct HostHttp(Arc<Host>);

#[async_trait::async_trait]
impl HttpClient for HostHttp {
    async fn send(&self, req: Req) -> Result<Resp, HttpError> {
        let (request, body) = Request::of(req);
        let (open, answer) = self.0.open(Question::Http(request), &body);
        let head: Head = answer.get::<Result<_, HttpError>>().await.0?;
        // Asked for ahead by one, so that the host fetches a piece while the module works on the last.
        let next = |open: &Open| open.host.ask(Question::More { of: open.id }, &[]).1;
        let first = next(&open);
        let body = stream::try_unfold((open, first), move |(open, piece)| async move {
            let (more, piece): (Result<bool, HttpError>, _) = piece.get().await;
            Ok(more?.then(|| {
                let after = next(&open);
                (piece, (open, after))
            }))
        });
        let resp = head.with_body(Box::pin(body));
        Ok(resp.unwrap_or_else(|| end("an answer that isn't a response")))
    }
}

impl Clock for Host {
    fn now(&self) -> Timestamp {
        self.ask_now::<Now>(Question::Now).now
    }
    fn synced(&self) -> bool {
        self.ask_now::<Now>(Question::Now).synced
    }
}

struct HostSlots(Arc<Host>);

impl HostSlots {
    async fn during(&self, question: Question, work: BoxFuture<'_, ()>) {
        let (open, has_slots) = self.0.open(question, &[]);
        work.await;
        drop(open);
        has_slots.get::<()>().await;
    }
}

#[async_trait::async_trait]
impl WaitSlot for HostSlots {
    async fn released(&self, wait: BoxFuture<'_, ()>) {
        self.during(Question::Waiting, wait).await;
    }
    async fn downloading(&self, download: BoxFuture<'_, ()>) {
        self.during(Question::Downloading, download).await;
    }
}

/// For the texts that the module removes secrets from, by the name that they have in the host's.
fn remember(name: &str, value: &str) {
    remember_values(&[(format!("provider:{name}"), value.to_owned())].into());
}

#[async_trait::async_trait]
impl Store for Host {
    async fn secret(&self, name: &str) -> Result<Option<Secret>, StoreError> {
        let secret: Option<Secret> = self.store(Question::Secret(name.into())).await?;
        if let Some(s) = &secret {
            remember(name, &s.value);
        }
        Ok(secret)
    }
    async fn secret_names(&self) -> Result<Vec<String>, StoreError> {
        self.store(Question::SecretNames).await
    }
    async fn put_secret(&self, name: &str, value: &str, expect: Expect) -> Result<u64, StoreError> {
        remember(name, value);
        self.store(Question::PutSecret(name.into(), value.into(), expect))
            .await
    }
    async fn delete_secret(&self, name: &str, expect: Expect) -> Result<bool, StoreError> {
        self.store(Question::DeleteSecret(name.into(), expect)).await
    }
    async fn tasks(&self) -> Result<Vec<Task>, StoreError> {
        self.store(Question::Tasks).await
    }
    async fn schedule(&self, name: &str, schedule: Schedule) -> Result<(), StoreError> {
        self.store(Question::Schedule(name.into(), schedule)).await
    }
    async fn cancel(&self, name: &str) -> Result<bool, StoreError> {
        self.store(Question::CancelTask(name.into())).await
    }
}
