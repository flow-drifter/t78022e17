//! Lookup modules as plugins: the same answers as linked, and what happens when a plugin fails.

#![allow(clippy::unwrap_used, clippy::expect_used, reason = "test code")]

mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::program;
use picket_download::process::lookups::{IDLE, LookupProgram, MAX_CALLS};
use picket_download::process::usage::{Taken, Usage};
use picket_lookup::plugin::{ConfigDescription, Declined, ModuleDescription, Plugin, Runner};
use picket_provider_sdk::lookup::{
    Answer, HttpClient, HttpError, HttpRequest, HttpResponse, LookupCtx, LookupError, LookupModule, Verdict,
};
use picket_provider_sdk::testkit::{ManualClock, MockDns, MockHttp, connections};
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

fn ctx(provider: &str, http: Arc<dyn HttpClient>, dns: Arc<MockDns>) -> LookupCtx {
    let clock = ManualClock::new("2026-12-20T10:00:00Z".parse().unwrap());
    LookupCtx::new(provider, connections(http, dns), clock, CancellationToken::new())
}

fn no_dns() -> Arc<MockDns> {
    MockDns::new(|_, _| unreachable!())
}

/// An error without its backtrace, which `RUST_BACKTRACE` adds and which says where it was made.
fn shown(r: Result<Answer, LookupError>) -> String {
    let shown = r.map_or_else(|e| format!("{e:?}"), |a| format!("{a:?}"));
    let end = shown.find("\n\nStack backtrace:").unwrap_or(shown.len());
    shown[..end].to_owned()
}

/// Asks the linked module and the plugin the same, and expects the same answers and requests. An answer's
/// `respond` is given the number of the question.
async fn same(
    linked: &dyn LookupModule,
    config: &Value,
    names: &[&str],
    http: impl Fn(&HttpRequest) -> Result<HttpResponse, HttpError> + Send + Sync + Clone + 'static,
    dns: impl Fn(&[u8]) -> Vec<u8> + Send + Sync + Clone + 'static,
) -> Vec<String> {
    let program = program(linked.id());
    let described = program.describe_lookup_module().await.unwrap();
    assert_eq!(
        (described.module.id.as_str(), described.version.as_str()),
        (linked.id(), "1.2.3")
    );
    assert_eq!(described.module.config_schema, linked.config_schema().to_value());
    let settings = program.describe_settings(config).await.unwrap();
    assert_eq!(linked.validate(config), Ok(()));
    assert_eq!(settings.batch, linked.batch_settings(config));
    assert_eq!(settings.self_test, linked.self_test(config));
    let refused = json!({"no": "such setting"});
    assert_eq!(
        program.describe_settings(&refused).await.unwrap_err(),
        Declined::Refused(linked.validate(&refused).unwrap_err())
    );

    let plugin = LookupProgram::new(program);
    let mut seen = vec![];
    for linked in [Some(linked), None] {
        let (h, d) = (MockHttp::new(http.clone()), dns.clone());
        let dns = MockDns::new(move |_, q| Ok(d(q)));
        let ctx = ctx("p", h.clone(), dns.clone());
        let mut log = vec![];
        for name in names {
            let answer = match linked {
                Some(module) => module.lookup(&ctx, config, name).await,
                None => plugin.lookup(&ctx, config, &[*name], false).await.map(|mut a| {
                    assert_eq!(a.len(), 1);
                    a.remove(*name).unwrap()
                }),
            };
            log.push(shown(answer));
        }
        for r in h.sent() {
            log.push(format!(
                "{r:?} {:?}",
                r.headers.iter().map(|h| &h.value).collect::<Vec<_>>()
            ));
        }
        // Without the ID, which is random.
        log.extend(dns.sent().iter().map(|(s, q)| format!("{s:?} {:?}", &q[2..])));
        seen.push(log);
    }
    let [linked, plugin] = seen.try_into().unwrap();
    assert_eq!(linked, plugin);
    linked
}

#[tokio::test]
async fn the_example_and_http_json() {
    let answer = |r: &HttpRequest| match r.url.path().rsplit('/').next().unwrap() {
        "bad.test" => Ok(MockHttp::response(200, &[], br#"{"verdict": "block"}"#)),
        "limited.test" => Ok(MockHttp::response(429, &[("retry-after", "7")], b"")),
        "denied.test" => Ok(MockHttp::response(401, &[], b"")),
        "slow.test" => Err(HttpError::Timeout("reading".into())),
        "away.test" => Err(HttpError::RouteUnavailable("no route".into())),
        _ => Ok(MockHttp::response(200, &[], br#"{"verdict": "clean"}"#)),
    };
    let names = [
        "bad.test",
        "good.test",
        "limited.test",
        "denied.test",
        "slow.test",
        "away.test",
    ];
    let config = json!({"url": "https://api.example/v1/", "key": "k-1"});
    let log = same(&reference_lookup::Example, &config, &names, answer, |_| vec![]).await;
    assert!(log[0].contains("Block") && log[1].contains("Clean"), "{log:?}");

    let config = json!({
        "url": "https://api.example/v1/{domain}",
        "verdict": {"path": "$.verdict", "block_if": "== \"block\"", "clean_if": "== \"clean\""},
    });
    let module = picket_lookup_http_json::Module;
    module.validate(&config).unwrap();
    let log = same(&module, &config, &names, answer, |_| vec![]).await;
    assert!(log[0].contains("Block") && log[1].contains("Clean"), "{log:?}");
}

/// An answer with the address 0.0.0.0 for a query of a name and a type.
fn sinkhole(query: &[u8]) -> Vec<u8> {
    let name = query[12..].iter().position(|b| *b == 0).unwrap();
    let question = &query[12..12 + name + 5];
    let mut answer = query[..2].to_vec();
    answer.extend([0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
    answer.extend(question);
    answer.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 0, 0, 0, 0]);
    answer
}

#[tokio::test]
async fn dns() {
    let module = picket_lookup_dns::Module;
    for preset in module.presets() {
        let Ok((config, _)) = (preset.build)(&json!({"profile_id": "abc123"})) else {
            continue;
        };
        let refuse = |_: &HttpRequest| Err(HttpError::Refused("no".into()));
        let log = same(&module, &config, &["bad.test"], refuse, sinkhole).await;
        assert!(log.len() > 1, "{log:?}");
    }
}

/// Answers once the test lets it.
struct Held {
    asked: tokio::sync::mpsc::UnboundedSender<String>,
    release: Arc<Semaphore>,
}

#[async_trait::async_trait]
impl HttpClient for Held {
    async fn send(&self, req: HttpRequest) -> Result<HttpResponse, HttpError> {
        self.asked.send(req.url.path().to_owned()).unwrap();
        self.release.acquire().await.unwrap().forget();
        Ok(MockHttp::response(200, &[], b""))
    }
}

/// A plugin with faults, two providers' contexts, and the client that holds back the answers for `held…`.
struct Bench {
    plugin: Arc<LookupProgram>,
    lines: common::Lines,
    usage: Arc<Usage>,
    ctx: Arc<LookupCtx>,
    other: Arc<LookupCtx>,
    asked: tokio::sync::mpsc::UnboundedReceiver<String>,
    release: Arc<Semaphore>,
}

impl Bench {
    fn new() -> Self {
        let (tx, asked) = tokio::sync::mpsc::unbounded_channel();
        let release = Arc::new(Semaphore::new(0));
        let (plugin, lines) = common::listened("faulty_lookup");
        let usage = Arc::new(Usage::default());
        plugin.count_in(usage.clone());
        let http = Arc::new(Held {
            asked: tx,
            release: release.clone(),
        });
        Self {
            plugin: Arc::new(LookupProgram::new(plugin)),
            lines,
            usage,
            ctx: Arc::new(ctx("p", http.clone(), no_dns())),
            other: Arc::new(ctx("q", http, no_dns())),
            asked,
            release,
        }
    }

    async fn ask(&self, name: &str) -> Result<Answer, LookupError> {
        ask(&self.plugin, &self.ctx, name).await
    }

    /// Asks in a task of its own.
    fn asking(&self, name: &str) -> tokio::task::JoinHandle<Result<Answer, LookupError>> {
        let (plugin, ctx, name) = (self.plugin.clone(), self.ctx.clone(), name.to_owned());
        tokio::spawn(async move { ask(&plugin, &ctx, &name).await })
    }

    /// The process that answers now.
    async fn pid(&self) -> u64 {
        detail(self.ask("a.test").await, "pid").as_u64().unwrap()
    }
}

async fn ask(plugin: &LookupProgram, ctx: &LookupCtx, name: &str) -> Result<Answer, LookupError> {
    let answers = plugin.lookup(ctx, &json!({"n": 1}), &[name], false).await;
    answers.map(|mut a| a.remove(name).unwrap())
}

fn detail(answer: Result<Answer, LookupError>, key: &str) -> Value {
    answer.unwrap().detail.unwrap()[key].clone()
}

fn alive(pid: u64) -> bool {
    std::fs::metadata(format!("/proc/{pid}")).is_ok()
}

#[tokio::test]
async fn one_process_for_all_with_a_state_for_each_provider() {
    let b = Bench::new();
    let pid = b.pid().await;
    assert_eq!(detail(b.ask("b.test").await, "count"), 1);
    let other = ask(&b.plugin, &b.other, "a.test").await;
    assert_eq!(detail(other, "count"), 0);
    let other = ask(&b.plugin, &b.other, "a.test").await;
    assert_eq!(detail(other, "pid"), pid);
    // Another configuration keeps the state, as the context does.
    let changed = b
        .plugin
        .lookup(&b.ctx, &json!({"n": 2}), &["a.test"], false)
        .await;
    let changed = changed
        .map(|mut a| a.remove("a.test").unwrap())
        .unwrap()
        .detail
        .unwrap();
    assert_eq!(
        (&changed["config"]["n"], &changed["count"]),
        (&json!(2), &json!(2))
    );
    // Its lines say that they can hold names.
    common::until("the log", || {
        b.lines
            .lock()
            .unwrap()
            .contains(&("asked about b.test".to_owned(), true))
    })
    .await;
    drop(b);
    common::until("the process to end", || !alive(pid)).await;
}

/// Answers come as they are ready, not in the order of the questions.
#[tokio::test]
async fn many_lookups_at_once() {
    let mut b = Bench::new();
    let first = b.asking("held-1.test");
    assert_eq!(b.asked.recv().await.unwrap(), "/held-1.test");
    assert!(b.ask("a.test").await.is_ok());
    assert!(!first.is_finished());
    // As many as there are places. One more is refused at once, and it is no fault of the provider's.
    let more: Vec<_> = (1..MAX_CALLS)
        .map(|n| b.asking(&format!("held-{n}.test")))
        .collect();
    for _ in &more {
        b.asked.recv().await.unwrap();
    }
    let e = b.ask("a.test").await.unwrap_err();
    assert!(
        matches!(&e, LookupError::RouteUnavailable(why) if why == "the plugin has 64 lookups under way"),
        "{e:?}"
    );
    b.release.add_permits(MAX_CALLS);
    for lookup in more.into_iter().chain([first]) {
        lookup.await.unwrap().unwrap();
    }
    assert!(b.ask("a.test").await.is_ok());
}

/// Its process stays, and each look counts only what it used since the one before.
#[tokio::test]
async fn what_a_process_that_stays_uses() {
    let b = Bench::new();
    let pid = b.pid().await;
    // As the kernel says it, in ticks of 10 ms.
    let ticks = || {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        let fields: Vec<_> = stat.rsplit_once(") ").unwrap().1.split(' ').collect();
        fields[11..15]
            .iter()
            .map(|f| f.parse::<u64>().unwrap())
            .sum::<u64>()
    };
    let (mut taken, mut before) = (0, 0);
    for _ in 0..5 {
        for _ in 0..50 {
            b.ask("a.test").await.unwrap();
        }
        before = ticks();
        let used = b.usage.take();
        assert!(used.memory > 100_000, "{used:?}");
        taken += used.cpu_ms;
    }
    let hz = rustix::param::clock_ticks_per_second();
    let all = (before * 1000 / hz)..=(ticks() * 1000 / hz);
    assert!(all.contains(&taken), "{taken} isn't in {all:?}");
    let usage = b.usage.clone();
    drop(b);
    common::until("the process to end", || !alive(pid)).await;
    usage.take();
    assert_eq!(usage.take(), Taken::default());
}

/// A crash ends the open lookups at once. The next process waits for its pause.
#[tokio::test]
async fn a_crash() {
    let mut b = Bench::new();
    let pid = b.pid().await;
    let e = b.ask("panic.test").await.unwrap_err();
    assert!(matches!(e, LookupError::Other(_)), "as when it is linked: {e:?}");
    assert_eq!(b.pid().await, pid, "a panic fails its lookup alone");

    assert!(b.ask("secret-habit.test").await.is_ok());
    let held = b.asking("held.test");
    b.asked.recv().await.unwrap();
    let e = b.ask("exit.test").await.unwrap_err();
    assert!(matches!(e, LookupError::Failed(_)), "{e:?}");
    let why = "the plugin ended without a result (exit status: 3)";
    assert!(e.to_string().starts_with(why), "{e}");
    let e = held.await.unwrap().unwrap_err();
    assert_eq!(e.to_string(), why, "without the names in the log");
    assert!(b.plugin.end_of_log(why).unwrap().contains("secret-habit.test"));
    let e = b.ask("a.test").await.unwrap_err();
    assert!(
        matches!(&e, LookupError::RouteUnavailable(e) if e.starts_with(why)),
        "in the pause: {e:?}"
    );

    let again = Mutex::new(None);
    common::until_async("the next process", async || {
        let answer = b.ask("a.test").await;
        let up = answer.is_ok();
        *again.lock().unwrap() = Some(answer);
        up
    })
    .await;
    let again = again.into_inner().unwrap().unwrap();
    assert_ne!(detail(again, "pid"), pid);
    assert_eq!(b.plugin.failing(), None, "one bad name");
}

/// Processes in a row that end without an answer. The first one that answers ends the trouble.
#[tokio::test]
async fn a_plugin_that_keeps_crashing() {
    let b = Bench::new();
    for n in 1..=3 {
        common::until_async("the end of the pause", async || {
            !matches!(b.ask("exit.test").await, Err(LookupError::RouteUnavailable(_)))
        })
        .await;
        assert_eq!(b.plugin.status().crashes, n);
        assert_eq!(b.plugin.failing().is_some(), n == 3, "{n}");
    }
    let why = b.plugin.failing().unwrap();
    assert!(why.contains("exit status: 3"), "{why}");
    common::until_async("an answer", async || b.ask("a.test").await.is_ok()).await;
    assert_eq!(b.plugin.failing(), None);
}

/// Lets this long pass on the clock.
async fn later(s: u64) {
    tokio::time::pause();
    tokio::time::sleep(Duration::from_secs(s)).await; // flaky-ok: the clock is paused
    tokio::time::resume();
}

/// A plugin that answers, and crashes soon after each start, is held back once the pauses are at their longest. That
/// ends while its process still runs.
#[tokio::test]
async fn a_plugin_that_answers_and_keeps_crashing_is_held_back() {
    let b = Bench::new();
    let crash = async || {
        assert!(b.ask("a.test").await.is_ok());
        let e = b.ask("exit.test").await.unwrap_err();
        assert!(matches!(e, LookupError::Failed(_)), "{e:?}");
        assert_eq!(b.plugin.failing(), None, "it answers");
    };
    for n in 1..=9 {
        crash().await;
        assert_eq!(b.plugin.held_back(), None, "{n}");
        later(1 << (n - 1)).await;
    }
    crash().await;
    assert_eq!(b.plugin.held_back(), Some(10));
    later(300).await;
    crash().await;
    assert_eq!(b.plugin.held_back(), Some(11));

    later(300).await;
    assert_eq!(b.plugin.held_back(), Some(11), "nothing was asked since");
    let pid = b.pid().await;
    later(500).await;
    assert_eq!(b.pid().await, pid);
    assert_eq!(b.plugin.held_back(), Some(11), "it could crash again soon");
    later(100).await;
    assert_eq!(b.plugin.held_back(), None);
    assert_eq!(b.pid().await, pid, "it still runs");
    crash().await;
    assert_eq!(b.plugin.held_back(), None, "the pauses begin anew");
}

/// The pause counts from the crash, and starts anew once a process ended as it should.
#[tokio::test]
async fn the_pause_after_a_crash() {
    let b = Bench::new();
    let crash = async || {
        let e = b.ask("exit.test").await.unwrap_err();
        assert!(matches!(e, LookupError::Failed(_)), "{e:?}");
    };
    crash().await;
    for pause in [1, 2, 4] {
        let left = b.plugin.paused_until().unwrap() - tokio::time::Instant::now();
        assert!(
            left <= Duration::from_secs(pause) && left > Duration::from_secs(pause / 2),
            "{left:?}"
        );
        assert!(b.ask("a.test").await.is_err(), "in the pause of {pause} s");
        later(pause).await;
        assert_eq!(b.plugin.paused_until(), None);
        crash().await;
    }
    later(8).await;
    let pid = b.pid().await;
    later(IDLE.as_secs() + 1).await;
    common::until("the process to end", || !alive(pid)).await;
    crash().await;
    later(1).await;
    assert!(b.ask("a.test").await.is_ok());
}

/// Lookups that nobody waits for any more give their places back, also those that the plugin hasn't got yet.
#[tokio::test]
async fn lookups_that_are_given_up() {
    let b = Bench::new();
    for _ in 0..3 {
        // Before the process runs, and while it does.
        let many: Vec<_> = (0..MAX_CALLS).map(|_| b.asking("hang.test")).collect();
        tokio::task::yield_now().await;
        for lookup in many {
            lookup.abort();
        }
        common::until_async("the places", async || b.ask("a.test").await.is_ok()).await;
    }
    assert_eq!(b.plugin.status().crashes, 0);
}

/// A lookup whose time is over goes; the process stays as long as it shows that it still works.
#[tokio::test]
async fn a_hang() {
    let b = Bench::new();
    let pid = b.pid().await;
    for name in ["hang.test", "blocks-one.test"] {
        let e = tokio::time::timeout(Duration::from_millis(100), b.ask(name)).await;
        assert!(e.is_err());
        assert_eq!(b.pid().await, pid, "{name}");
    }
    // All of its threads: it can't answer any more, and is ended.
    let e = tokio::time::timeout(Duration::from_millis(100), b.ask("blocks-all.test")).await;
    assert!(e.is_err());
    // From here on nothing happens but the clock.
    tokio::time::pause();
    let e = b.ask("a.test").await.unwrap_err();
    assert!(
        e.to_string()
            .starts_with("the plugin hangs: no sign of life for 5 seconds"),
        "{e}"
    );
    tokio::time::resume();
    common::until("the process to end", || !alive(pid)).await;
}

/// It ends after a while without a lookup, and comes back with the next, without a pause.
#[tokio::test]
async fn an_idle_process_ends() {
    let b = Bench::new();
    let pid = b.pid().await;
    tokio::time::pause();
    tokio::time::sleep(IDLE + Duration::from_secs(1)).await; // flaky-ok: the clock is paused
    tokio::time::resume();
    common::until("the process to end", || !alive(pid)).await;
    assert_ne!(b.pid().await, pid);
}

#[tokio::test]
async fn a_file_that_is_no_lookup_plugin() {
    let e = program("http").describe_lookup_module().await.unwrap_err();
    assert_eq!(e, "the plugin has a download module");
    let e = program("faulty_lookup").describe_module().await.unwrap_err();
    assert_eq!(e, "the plugin has a lookup module");
    let ctx = ctx("p", MockHttp::new(|_| unreachable!()), no_dns());
    for (name, why) in [
        ("text", "the file isn't a Picket plugin"),
        ("older", "the plugin was built for version"),
        ("no such file", "the plugin ended without a result"),
    ] {
        let e = ask(&LookupProgram::new(program(name)), &ctx, "a.test")
            .await
            .unwrap_err();
        assert!(
            matches!(&e, LookupError::RouteUnavailable(e) if e.starts_with(why)),
            "nothing was asked. {name}: {e}"
        );
    }
}

/// An answer counts only for the call and the name that it is for. Whatever else a plugin says is an error, never
/// "not listed".
#[tokio::test]
async fn wrong_answers() {
    let ctx = ctx("p", MockHttp::new(|_| unreachable!()), no_dns());
    let runner = Arc::new(Runs(LookupProgram::new(program("wrong_answers"))));
    let module = ModuleDescription {
        id: "wrong".into(),
        name: None,
        config_schema: json!({"type": "object"}),
    };
    let plugin = Plugin::new("build".into(), module, [], Ok(runner));
    let ask = async |name: &str| plugin.lookup(&ctx, &json!({}), name).await;
    let e = ask("another-name.test").await.unwrap_err();
    assert!(
        matches!(&e, LookupError::Failed(e) if e.to_string() == "the plugin gave no answer for the name"),
        "{e:?}"
    );
    for name in ["another-call.test", "a.test", "b.test"] {
        assert_eq!(ask(name).await.unwrap().verdict, Verdict::Clean, "{name}");
    }
    for name in ["rubbish", "unknown", "cut", "another_job"] {
        a_faulty_process(name, &ctx).await;
    }
}

async fn a_faulty_process(name: &str, ctx: &LookupCtx) {
    let e = ask(&LookupProgram::new(program(name)), ctx, "a.test").await;
    // The call may have reached the plugin before that, or not.
    assert!(
        matches!(e, Err(LookupError::Failed(_) | LookupError::RouteUnavailable(_))),
        "{name}: {e:?}"
    );
}

/// As Core runs a plugin's program.
struct Runs(LookupProgram);

#[async_trait::async_trait]
impl Runner for Runs {
    async fn describe(&self, _: &Value) -> Result<ConfigDescription, Declined> {
        Err(Declined::Unanswered("not asked here".into()))
    }
    async fn lookup(
        &self,
        ctx: &LookupCtx,
        config: &Value,
        names: &[&str],
        batch: bool,
    ) -> Result<BTreeMap<String, Answer>, LookupError> {
        self.0.lookup(ctx, config, names, batch).await
    }
}
