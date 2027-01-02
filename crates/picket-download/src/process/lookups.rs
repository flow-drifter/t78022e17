//! A plugin with a lookup module. Its process stays and answers many lookups at once.
//!
//! One task owns the process, its calls and its questions, from the start on: a caller whose time runs out
//! holds up nobody. The process is started by the first lookup and ends after [`IDLE`] without one, or with
//! [`LookupProgram`]. When it ends in any other way, all open lookups fail at once, and it is started again by
//! the next lookup after a pause.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use futures_util::future::BoxFuture;
use futures_util::stream::FuturesUnordered;
use futures_util::{FutureExt, StreamExt};
use picket_provider_sdk::Clock;
use picket_provider_sdk::lookup::{
    Answer, ConfigDescription, Connections, HttpError, HttpRequest, LookupCtx, LookupError,
};
use picket_provider_sdk::plugin::messages::{
    Job, LookupHead, Lookups, MAX_TO_HOST, Now, Outcome, Question, ToHost, ToPlugin,
};
use picket_provider_sdk::secrets::remembered_in;
use serde_json::Value;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, WeakUnboundedSender, unbounded_channel};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::usage::memory_of;
use super::{
    AnyModule, DescribedLookup, End, OTHER_RESULT, Place, Process, Program, json, lock, messages_of, short,
};
use crate::plugin::Declined;

/// The most lookups that a plugin has open at once, over all its providers.
pub const MAX_CALLS: usize = 64;
/// How long the process stays without a lookup.
pub const IDLE: Duration = Duration::from_secs(10 * 60);
/// The pause after the first unexpected end. It doubles with each further one, up to `MAX_PAUSE`.
const FIRST_PAUSE: Duration = Duration::from_secs(1);
const MAX_PAUSE: Duration = Duration::from_secs(5 * 60);
/// After this long without an unexpected end the pauses begin anew.
const GOOD: Duration = Duration::from_secs(10 * 60);
/// How long a plugin takes at most to show that it still works, once a lookup has run out of time.
const SIGN_OF_LIFE: Duration = Duration::from_secs(5);
/// The largest body of an answer to a module.
const MAX_BODY: usize = 16 << 20;

/// The most requests and queries that it has open at once: one for each name of [`MAX_CALLS`] batches.
const MAX_QUESTIONS: usize = MAX_CALLS * 64;
/// How long a message to the plugin may take: it has a thread that does nothing but read.
const WRITE: Duration = Duration::from_secs(30);

type Answers = Result<BTreeMap<String, Answer>, LookupError>;

/// A plugin's file with a lookup module, and its process while there is one.
pub struct LookupProgram {
    program: Program,
    places: Arc<Semaphore>,
    live: Mutex<Option<Live>>,
    ends: Arc<Mutex<Ends>>,
}

/// How the process does, for people.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub running: bool,
    /// How often it ended unexpectedly since the host started, or didn't start.
    pub crashes: u32,
    /// The memory of its own, in bytes, without mapped files.
    pub memory: Option<u64>,
}

/// The unexpected ends of the processes.
#[derive(Default)]
struct Ends {
    all: u32,
    /// Since one ended as it should, or had lived for [`GOOD`]: the pause goes by them.
    in_a_row: u32,
    /// Since one gave an answer.
    silent: u32,
    /// The last process's, unless it ended as it should.
    last: Option<Ended>,
}

struct Ended {
    at: Instant,
    why: String,
    /// The last lines of its log.
    log: String,
}

impl Ends {
    fn add(&mut self, started: Instant, answered: bool, why: String, log: String) {
        let at = Instant::now();
        self.all += 1;
        self.in_a_row = if at - started >= GOOD {
            1
        } else {
            self.in_a_row + 1
        };
        self.silent = if answered { 0 } else { self.silent + 1 };
        self.last = Some(Ended { at, why, log });
    }

    /// How long a pause after the last one is.
    fn pause_length(&self) -> Duration {
        let pause = FIRST_PAUSE.saturating_mul(1 << self.in_a_row.saturating_sub(1).min(16));
        pause.min(MAX_PAUSE)
    }

    /// Until when there is no process, and why, while the pause lasts.
    fn pause(&self) -> Option<(Instant, &str)> {
        let last = self.last.as_ref()?;
        let until = last.at + self.pause_length();
        (Instant::now() < until).then_some((until, &last.why))
    }
}

/// So many processes in a row that ended without an answer are more than a bad name or moment.
const SILENT: u32 = 3;

/// The task that has the process.
#[derive(Clone)]
struct Live {
    tell: UnboundedSender<Told>,
    started: Instant,
    pid: Arc<OnceLock<i32>>,
}

enum Told {
    Lookup {
        call: u64,
        provider: Provider,
        config: Value,
        names: Vec<String>,
        batch: bool,
        deadline: Option<Instant>,
        call_of: Call,
    },
    /// Its caller has gone.
    GivenUp(u64),
    /// The context of this provider is gone.
    Forget(u64),
}

/// Where a lookup's answer goes, and the place that it takes until then: also while it waits for the process, so
/// that no more than [`MAX_CALLS`] of them are kept.
struct Call {
    answers: oneshot::Sender<Answers>,
    _place: OwnedSemaphorePermit,
}

/// A lookup provider's context, by a number of its own.
#[derive(Clone)]
struct Provider {
    number: u64,
    name: String,
    connections: Connections,
    clock: Arc<dyn Clock>,
}

/// The number of a [`LookupCtx`], in the state that the context keeps, so that it ends with it.
struct Number {
    number: u64,
    known_to: Mutex<Option<WeakUnboundedSender<Told>>>,
}

fn next_number() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

impl Default for Number {
    fn default() -> Self {
        Self {
            number: next_number(),
            known_to: Mutex::default(),
        }
    }
}

impl Drop for Number {
    fn drop(&mut self) {
        if let Some(tell) = lock(&self.known_to)
            .as_ref()
            .and_then(WeakUnboundedSender::upgrade)
        {
            // Without its process there is nothing to forget.
            tell.send(Told::Forget(self.number)).ok();
        }
    }
}

/// Gives a lookup up when its caller is dropped before the answer.
struct Waiting<'a> {
    call: u64,
    tell: &'a UnboundedSender<Told>,
    answered: bool,
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        if !self.answered {
            self.tell.send(Told::GivenUp(self.call)).ok();
        }
    }
}

/// Nothing was asked: that is no fault of the provider, nor of the name.
fn not_asked(why: &str) -> LookupError {
    LookupError::RouteUnavailable(why.to_owned())
}

impl Program {
    /// [`Program::describe_module`] for a lookup module.
    pub async fn describe_lookup_module(&self) -> Result<DescribedLookup, String> {
        match self.describe_any().await? {
            AnyModule::Lookup(d) => Ok(d),
            AnyModule::Download(_) => Err("the plugin has a download module".into()),
        }
    }

    /// What the module says of `config`, whose secrets are placeholders, or why it refuses it.
    pub async fn describe_settings(&self, config: &Value) -> Result<ConfigDescription, Declined> {
        let config = config.clone();
        match self.describe_by(Job::DescribeSettings { config }).await {
            Ok(Outcome::Settings(described)) => described.map_err(Declined::Refused),
            Ok(_) => Err(Declined::Unanswered(OTHER_RESULT.into())),
            Err(why) => Err(Declined::Unanswered(why)),
        }
    }
}

impl LookupProgram {
    pub fn new(program: Program) -> Self {
        Self {
            program,
            places: Arc::new(Semaphore::new(MAX_CALLS)),
            live: Mutex::default(),
            ends: Arc::default(),
        }
    }

    /// Why the plugin doesn't get anywhere: it keeps ending before it answers.
    pub fn failing(&self) -> Option<String> {
        let ends = lock(&self.ends);
        let last = ends.last.as_ref().filter(|_| ends.silent >= SILENT)?;
        Some(last.why.clone())
    }

    /// How often it ended unexpectedly, once the pauses after that have reached their longest, until a process has
    /// lived for [`GOOD`].
    pub fn held_back(&self) -> Option<u32> {
        let live = lock(&self.live).clone().filter(|live| !live.tell.is_closed());
        let good = live.is_some_and(|live| live.started.elapsed() >= GOOD);
        let ends = lock(&self.ends);
        (ends.pause_length() == MAX_PAUSE && !good).then_some(ends.all)
    }

    /// The end of the pause after a crash.
    pub fn paused_until(&self) -> Option<Instant> {
        lock(&self.ends).pause().map(|(until, _)| until)
    }

    /// The last lines that the last process wrote, if it ended because of `why`. The errors of lookups leave them
    /// out, as they can hold names of other lookups, and such an error can get into an alert.
    pub fn end_of_log(&self, why: &str) -> Option<String> {
        let ends = lock(&self.ends);
        let last = ends.last.as_ref().filter(|last| last.why == why)?;
        Some(last.log.clone())
    }

    pub fn status(&self) -> Status {
        let live = lock(&self.live).clone().filter(|live| !live.tell.is_closed());
        Status {
            running: live.is_some(),
            crashes: lock(&self.ends).all,
            memory: live.and_then(|live| memory_of(*live.pid.get()?)),
        }
    }

    /// One lookup, or a batch, as the methods of [`LookupModule`](picket_provider_sdk::lookup::LookupModule).
    /// Its caller limits its time by dropping it.
    pub async fn lookup(&self, ctx: &LookupCtx, config: &Value, names: &[&str], batch: bool) -> Answers {
        let Ok(place) = self.places.clone().try_acquire_owned() else {
            return Err(not_asked(&format!(
                "the plugin has {MAX_CALLS} lookups under way"
            )));
        };
        let live = self.live()?;
        let number = ctx.state::<Number>();
        *lock(&number.known_to) = Some(live.tell.downgrade());
        let (tx, answers) = oneshot::channel();
        let call = next_number();
        let told = Told::Lookup {
            call,
            provider: Provider {
                number: number.number,
                name: ctx.provider_id().to_owned(),
                connections: ctx.connections(),
                clock: ctx.clock(),
            },
            config: config.clone(),
            names: names.iter().map(|n| (*n).to_owned()).collect(),
            batch,
            deadline: ctx.deadline(),
            call_of: Call {
                answers: tx,
                _place: place,
            },
        };
        // A task that has just ended takes nothing: `answers` ends at once then.
        live.tell.send(told).ok();
        let mut waiting = Waiting {
            call,
            tell: &live.tell,
            answered: false,
        };
        let answers = answers.await;
        waiting.answered = true;
        answers
            .unwrap_or_else(|_| Err(not_asked("the plugin has just ended")))
            .map_err(shortened)
    }

    /// The task with the process, started if there is none and no pause holds.
    fn live(&self) -> Result<Live, LookupError> {
        let mut live = lock(&self.live);
        if let Some(live) = live.as_ref().filter(|live| !live.tell.is_closed()) {
            return Ok(live.clone());
        }
        if let Some((_, why)) = lock(&self.ends).pause() {
            return Err(not_asked(why));
        }
        let (tell, told) = unbounded_channel();
        let new = Live {
            tell,
            started: Instant::now(),
            pid: Arc::default(),
        };
        *live = Some(new.clone());
        // Without its sender: the task ends when the last one is gone.
        let (started, pid, ends) = (new.started, new.pid.clone(), self.ends.clone());
        tokio::spawn(run(self.program.clone(), told, started, pid, ends));
        Ok(new)
    }
}

/// An error of the module, at most as long as a check's.
fn shortened(e: LookupError) -> LookupError {
    let text = |e: anyhow::Error| anyhow::Error::msg(short(format!("{e:#}")));
    match e {
        LookupError::Failed(e) => LookupError::Failed(text(e)),
        LookupError::Other(e) => LookupError::Other(text(e)),
        LookupError::InvalidCredentials(e) => LookupError::InvalidCredentials(text(e)),
        LookupError::RouteUnavailable(why) => LookupError::RouteUnavailable(short(why)),
        LookupError::Refused { retry_after, message } => LookupError::Refused {
            retry_after,
            message: short(message),
        },
        other @ LookupError::Rejected { .. } => other,
    }
}

/// Has the process from its start to its end.
async fn run(
    program: Program,
    told: UnboundedReceiver<Told>,
    started: Instant,
    pid: Arc<OnceLock<i32>>,
    ends: Arc<Mutex<Ends>>,
) {
    let place = Place {
        names: true,
        ..Place::default()
    };
    let mut serving = Serving {
        told,
        calls: HashMap::new(),
        providers: HashMap::new(),
        open: HashMap::new(),
        clock: None,
        secrets: place.secrets.clone(),
        answered: false,
        ends: ends.clone(),
    };
    let start = tokio::task::spawn_blocking(move || Process::start(&program, place));
    let end = match start.await.map_err(|e| e.to_string()).and_then(|p| p) {
        Err(why) => Some((why, String::new())),
        Ok(mut process) => {
            pid.set(process.group.as_raw_nonzero().get()).ok();
            match serving.serve(&mut process).await {
                Ok(()) => None,
                Err(end) => Some(process.why_and_log(end).await),
            }
        }
    };
    let (asked, not) = match end {
        Some((why, log)) => {
            lock(&ends).add(started, serving.answered, why.clone(), log);
            (why.clone(), why)
        }
        None => {
            let mut ends = lock(&ends);
            (ends.in_a_row, ends.last) = (0, None);
            (String::new(), "the plugin has just ended".into())
        }
    };
    for (_, caller) in serving.calls.drain() {
        let why = anyhow::Error::msg(asked.clone());
        caller.answers.send(Err(LookupError::Failed(why))).ok();
    }
    // The plugin never heard of these.
    serving.told.close();
    while let Ok(told) = serving.told.try_recv() {
        if let Told::Lookup { call_of, .. } = told {
            call_of.answers.send(Err(not_asked(&not))).ok();
        }
    }
}

struct Serving {
    told: UnboundedReceiver<Told>,
    calls: HashMap<u64, Call>,
    /// Those that the plugin knows, with the configuration it has of each.
    providers: HashMap<u64, (Provider, Value)>,
    /// Requests and queries that the plugin hasn't given up.
    open: HashMap<u64, CancellationToken>,
    /// All providers have the same.
    clock: Option<Arc<dyn Clock>>,
    secrets: super::Secrets,
    /// The process has answered a lookup.
    answered: bool,
    ends: Arc<Mutex<Ends>>,
}

type Asked = (usize, u64, Option<(Value, Bytes)>);

/// A plugin that doesn't take a message would hold up this task, and with it the look for a sign of life.
async fn write(process: &mut Process, message: &ToPlugin, bytes: &[u8]) -> Result<(), End> {
    let written = tokio::time::timeout(WRITE, process.write(message, bytes)).await;
    Ok(written.map_err(|_| End::Refused("the plugin hangs: it doesn't read any more".into()))??)
}

impl Serving {
    /// Until nobody has needed it for [`IDLE`], or its [`LookupProgram`] is gone.
    async fn serve(&mut self, process: &mut Process) -> Result<(), End> {
        let output = process.greet(Job::Lookups).await?;
        let mut messages = std::pin::pin!(messages_of(output));
        let mut asked = FuturesUnordered::<BoxFuture<'static, Asked>>::new();
        let (mut held, mut alive_by) = (0, None);
        let mut idle_at = Instant::now() + IDLE;
        loop {
            if !self.calls.is_empty() {
                idle_at = Instant::now() + IDLE;
            }
            tokio::select! {
                told = self.told.recv() => match told {
                    None => return Ok(()),
                    Some(told) => {
                        if self.tell(process, told).await? && alive_by.is_none() {
                            write(process, &ToPlugin::Lookups(Lookups::Ping), &[]).await?;
                            alive_by = Some(Instant::now() + SIGN_OF_LIFE);
                        }
                    }
                },
                Some((size, id, answer)) = asked.next(), if !asked.is_empty() => {
                    held -= size;
                    self.open.remove(&id);
                    if let Some((answer, bytes)) = answer {
                        write(process, &ToPlugin::Answer { id, answer }, &bytes).await?;
                    }
                }
                message = messages.next() => {
                    let message = message.unwrap_or(Err(std::io::ErrorKind::UnexpectedEof.into()))?;
                    match message {
                        (ToHost::Ask { id, question }, bytes, size) => {
                            held += size;
                            if asked.len() >= MAX_QUESTIONS || held > MAX_TO_HOST {
                                return Err(End::Refused("the plugin asked for too much at once".into()));
                            }
                            asked.push(self.answer(id, question, bytes).map(move |a| (size, id, a)).boxed());
                        }
                        (ToHost::Over { id }, ..) => {
                            if let Some(over) = self.open.remove(&id) {
                                over.cancel();
                            }
                        }
                        (ToHost::Found { call, answers }, ..) => {
                            if !std::mem::replace(&mut self.answered, true) {
                                lock(&self.ends).silent = 0;
                            }
                            if let Some(caller) = self.calls.remove(&call) {
                                // Its caller may have gone in this moment.
                                caller.answers.send(answers.map(|a| a.into_iter().collect())).ok();
                            }
                        }
                        (ToHost::Alive, ..) => alive_by = None,
                        (ToHost::Done(_), ..) => return Err(End::Refused(OTHER_RESULT.into())),
                    }
                }
                () = tokio::time::sleep_until(alive_by.unwrap_or(idle_at)), if alive_by.is_some() => {
                    return Err(End::Refused(format!(
                        "the plugin hangs: no sign of life for {} seconds",
                        SIGN_OF_LIFE.as_secs()
                    )));
                }
                () = tokio::time::sleep_until(idle_at), if self.calls.is_empty() => return Ok(()),
            }
        }
    }

    /// Passes on what a caller says. True when a lookup ran out of time.
    async fn tell(&mut self, process: &mut Process, told: Told) -> Result<bool, End> {
        let message = match told {
            Told::Lookup {
                call,
                provider,
                config,
                names,
                batch,
                deadline,
                call_of,
            } => {
                // Its caller has gone while it waited here.
                if call_of.answers.is_closed() {
                    return Ok(false);
                }
                let number = provider.number;
                self.clock.get_or_insert_with(|| provider.clock.clone());
                if self
                    .providers
                    .get(&number)
                    .is_none_or(|(_, known)| *known != config)
                {
                    let secrets = remembered_in(&config);
                    self.secrets.add(&secrets);
                    let known = Lookups::Provider {
                        provider: number,
                        name: provider.name.clone(),
                        config: config.clone(),
                        secrets,
                    };
                    self.providers.insert(number, (provider, config));
                    write(process, &ToPlugin::Lookups(known), &[]).await?;
                }
                self.calls.insert(call, call_of);
                Lookups::Call {
                    call,
                    provider: number,
                    names,
                    batch,
                    left: deadline.map(|d| d.saturating_duration_since(Instant::now())),
                }
            }
            Told::GivenUp(call) => {
                if self.calls.remove(&call).is_none() {
                    return Ok(false);
                }
                write(process, &ToPlugin::Lookups(Lookups::Cancel { call }), &[]).await?;
                return Ok(true);
            }
            Told::Forget(number) => {
                if self.providers.remove(&number).is_none() {
                    return Ok(false);
                }
                Lookups::Forget { provider: number }
            }
        };
        write(process, &ToPlugin::Lookups(message), &[]).await?;
        Ok(false)
    }

    /// The answer to a question of the plugin's, from the clients of the lookup provider that it is for.
    /// `None`: nobody waits for one.
    fn answer(
        &mut self,
        id: u64,
        question: Question,
        bytes: Bytes,
    ) -> impl Future<Output = Option<(Value, Bytes)>> + use<> {
        let over = CancellationToken::new();
        self.open.insert(id, over.clone());
        let of = |number: &u64| self.providers.get(number).map(|(p, _)| p.clone());
        let provider = match &question {
            Question::LookupHttp { provider, .. } | Question::Dns { provider, .. } => of(provider),
            _ => None,
        };
        let clock = self.clock.clone();
        async move {
            if let Question::Now = question {
                // Asked by a thread that waits for it, also for a provider that has just gone.
                let clock = clock?;
                let now = Now {
                    now: clock.now(),
                    synced: clock.synced(),
                };
                return Some((json(&now), Bytes::new()));
            }
            // Its context has just gone, or the plugin asks for something that a lookup doesn't have.
            let provider = provider?;
            let answer = async {
                match question {
                    Question::LookupHttp {
                        request,
                        timeout,
                        max_body,
                        ..
                    } => {
                        let sent = match request.with_body(bytes) {
                            Some(request) => {
                                let request = HttpRequest {
                                    request: request.request,
                                    timeout,
                                    max_body: max_body.min(MAX_BODY),
                                };
                                provider.connections.http.send(request).await
                            }
                            None => Err(HttpError::Refused("not a request".into())),
                        };
                        let body = sent.as_ref().map_or_else(|_| Bytes::new(), |r| r.body.clone());
                        Some((json(&sent.map(|r| LookupHead::of(&r))), body))
                    }
                    Question::Dns { server, timeout, .. } => {
                        let found = provider.connections.dns.query(&server, &bytes, timeout).await;
                        let (done, answer) = match found {
                            Ok(answer) => (Ok(()), answer.into()),
                            Err(e) => (Err(e), Bytes::new()),
                        };
                        Some((json(&done), answer))
                    }
                    _ => None,
                }
            };
            tokio::select! {
                () = over.cancelled() => None,
                answer = answer => answer,
            }
        }
    }
}
