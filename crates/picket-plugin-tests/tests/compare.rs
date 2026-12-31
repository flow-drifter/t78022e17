//! Modules linked and as plugins: the same requests, answers, files and errors.
#![allow(clippy::unwrap_used, clippy::expect_used, reason = "test code")]

mod common;
#[allow(dead_code, reason = "the module's own tests use the rest")]
#[path = "../../../providers/download/gitlab/src/tests/fake.rs"]
mod fake_gitlab;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::program;
use futures_util::future::BoxFuture;
use picket_download::plugin::{Plugin, Runner};
use picket_download::{
    CheckOutcome, ConfigDescription, CooldownGate, Ctx, DownloadModule, FileCheck, LastRun,
    ModuleDescription, NewFiles, SqsAttribute, SqsDelivery, SqsMessage, WaitSlot,
};
use picket_provider_sdk::Clock;
use picket_provider_sdk::testkit::{
    ManualClock, MemoryStore, Reply, ReplyBody, Seen, Staging, TestClient, TestServer, gzip, tar,
};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

const NOW: &str = "2026-12-20T10:00:00.123456Z";

/// `linked` as a plugin.
async fn plugin(linked: &dyn DownloadModule) -> Plugin {
    let program = program(linked.id());
    let described = program.describe_module().await.unwrap();
    assert_eq!(described.module, ModuleDescription::of(linked));
    assert_eq!(described.version, "1.2.3");
    Plugin::new("test".into(), described.module, [], Ok(Arc::new(program)))
}

#[derive(Clone)]
struct Step {
    config: Value,
    files: Vec<&'static str>,
    select: Vec<String>,
    max: u64,
    idle: Duration,
}

fn step(config: Value, files: &[&'static str]) -> Step {
    Step {
        config,
        files: files.to_vec(),
        select: vec![],
        max: 1 << 20,
        idle: Duration::from_secs(30),
    }
}

/// Runs the steps, each from what the one before left, and writes down all that a host sees. Several
/// `modules` take turns.
async fn run(
    modules: &[&dyn DownloadModule],
    hosts: &[&str],
    answer: impl Fn(&Seen, usize) -> Reply + Send + Sync + 'static,
    steps: &[Step],
) -> Vec<String> {
    let at = Arc::new(AtomicUsize::new(0));
    let step_now = at.clone();
    let server = TestServer::start(hosts, move |seen| answer(seen, step_now.load(Ordering::SeqCst))).await;
    let staging = Staging::new();
    let clock = ManualClock::new(NOW.parse().unwrap());
    let mut log = vec![];
    let mut state = None;
    let mut last: BTreeMap<String, LastRun> = BTreeMap::new();
    let mut last_ok = None;
    for (n, step) in steps.iter().enumerate() {
        at.store(n, Ordering::SeqCst);
        server.clear();
        let http = Arc::new(TestClient::with_idle_timeout(&server, step.idle));
        let ctx = Ctx::new(http, "p", staging.path(), step.max, CancellationToken::new())
            .with_clock(clock.clone())
            .with_now(clock.now(), last_ok);
        let file = |f: &&str| FileCheck {
            file: (*f).to_owned(),
            last: last.get(*f).cloned(),
        };
        let feeds: Vec<FileCheck> = step.files.iter().map(file).collect();
        let check = modules[n % modules.len()]
            .check(&ctx, &step.config, state.as_ref(), &feeds, &step.select)
            .await;
        let mut requests: Vec<String> = server.seen().iter().map(|s| format!("{n} {s:?}")).collect();
        requests.sort();
        log.extend(requests);
        let (cooldown, incomplete) = (ctx.take_cooldown(), ctx.take_listing_incomplete());
        let given = ctx.scratch_given();
        log.push(format!(
            "{n} cooldown {cooldown:?} incomplete {incomplete:?} scratch {given}"
        ));
        let check = match check {
            Ok(check) => check,
            Err(e) => {
                log.push(format!("{n} failed: {e}"));
                continue;
            }
        };
        log.push(format!(
            "{n} {} {:?} {} {:?}",
            check.state, check.listing, check.forget_listing, check.state_after_edit
        ));
        state = Some(check.state);
        last_ok = Some(ctx.now);
        for (file, outcome) in check.files {
            log.push(match outcome {
                Err(e) => format!("{n} {file} failed: {e}"),
                Ok(CheckOutcome::Changed {
                    updated_at,
                    version,
                    state,
                    change_times,
                    file: list,
                    bytes,
                    method,
                }) => {
                    let text = std::fs::read(list.path()).unwrap();
                    assert!(list.is_staged());
                    let line = format!(
                        "{n} {file} {updated_at} {version} {state} {change_times:?} {bytes} {method} {} {} {} {:?}",
                        list.size(),
                        list.blake3(),
                        list.sha256(),
                        String::from_utf8_lossy(&text[..text.len().min(200)]),
                    );
                    let run = LastRun {
                        updated_at,
                        version,
                        state,
                    };
                    last.insert(file, run);
                    line
                }
                Ok(same) => {
                    let line = format!("{n} {file} {same:?}");
                    // Core stores it too.
                    if let CheckOutcome::Unchanged { state: Some(state), .. } = same
                        && let Some(last) = last.get_mut(&file)
                    {
                        last.state = state;
                    }
                    line
                }
            });
        }
        clock.advance(Duration::from_secs(3600));
    }
    log
}

/// Both ways see and give the same, also if they take turns: a plugin that replaces a built-in module goes on
/// from what that one left, and the other way round. Returns it, for the test to look at what it covers.
async fn same(
    linked: &dyn DownloadModule,
    hosts: &[&str],
    answer: impl Fn(&Seen, usize) -> Reply + Send + Sync + Clone + 'static,
    steps: &[Step],
) -> String {
    let plugin = plugin(linked).await;
    for step in steps {
        plugin.describe(&step.config).await;
        let described = plugin.described(&step.config).map(Arc::unwrap_or_clone);
        assert_eq!(described, ConfigDescription::of(linked, &step.config).ok());
    }
    let orders: [&[&dyn DownloadModule]; 4] = [&[linked], &[&plugin], &[linked, &plugin], &[&plugin, linked]];
    let run = |order| run(order, hosts, answer.clone(), steps);
    let (a, b, c, d) = tokio::join!(run(orders[0]), run(orders[1]), run(orders[2]), run(orders[3]));
    for other in [b, c, d] {
        for (a, b) in a.iter().zip(&other) {
            assert_eq!(a, b);
        }
        assert_eq!(a.len(), other.len());
    }
    a.join("\n")
}

const LIST: &str = "https://lists.example/list.txt";

/// A list that changes at every second step.
fn list(seen: &Seen, step: usize) -> Reply {
    let tag = format!("\"{}\"", step / 2);
    if seen.header("if-none-match") == Some(&tag) {
        return Reply::status(304).header("etag", &tag);
    }
    Reply::ok(format!("ads.example\nn{}.example\n", step / 2))
        .header("etag", &tag)
        .header("last-modified", "Sat, 19 Dec 2026 08:00:00 GMT")
}

/// A server with trouble, another one at each step.
fn trouble(seen: &Seen, step: usize) -> Reply {
    let stalled = || {
        let mut reply = Reply::ok("");
        reply.body = ReplyBody::Gated {
            chunk: "x".into(),
            release: CancellationToken::new(),
        };
        reply
    };
    match step {
        0 => Reply::status(404),
        1 => Reply::status(429).header("retry-after", "600"),
        2 => Reply::status(500),
        3 => Reply::ok("<html></html>").header("content-type", "text/html"),
        4 => Reply::ok("x".repeat(300_000)),
        5 => Reply::ok("late").held(&CancellationToken::new()),
        6 => stalled(),
        7 if seen.path != "/moved" => Reply::status(302).header("location", "/moved"),
        _ => Reply::ok("a.example\n".repeat(60_000)).gzip(),
    }
}

fn troubles(config: Value, file: &'static str) -> Vec<Step> {
    let mut steps = vec![step(config, &[file]); 9];
    steps[4].max = 100_000;
    steps[5].idle = Duration::from_millis(300);
    steps[6].idle = Duration::from_millis(300);
    steps
}

#[tokio::test]
async fn the_example() {
    let module = reference_download::Example;
    let steps = vec![step(json!({"url": LIST, "key": "k-1"}), &["domains.txt", "other.txt"]); 3];
    let log = same(&module, &["lists.example"], list, &steps).await;
    assert!(log.contains("ads.example\\nn1.example"), "{log}");
    let steps = troubles(json!({"url": LIST}), "domains.txt");
    let log = same(&module, &["lists.example"], trouble, &steps).await;
    assert!(log.contains("timed out"), "{log}");
}

#[tokio::test]
async fn http() {
    let module = picket_download_http::Module;
    let config = json!({"url": LIST, "headers": {"x-key": "k-1"}});
    let steps = vec![step(config.clone(), &["response"]); 4];
    let log = same(&module, &["lists.example"], list, &steps).await;
    assert!(log.contains("Unchanged"), "{log}");
    let log = same(
        &module,
        &["lists.example"],
        trouble,
        &troubles(config, "response"),
    )
    .await;
    assert!(log.contains("rate limited until"), "{log}");
    let archive = gzip(&tar(&[
        (b"a.txt", b'0', b"a.example\n"),
        (b"d/b.txt", b'0', b"b.example\n"),
    ]));
    let answer =
        move |_: &Seen, step: usize| Reply::ok(archive.clone()).header("etag", &format!("\"{step}\""));
    let steps = [
        step(json!({"url": LIST}), &["response"]),
        step(json!({"url": LIST}), &["a.txt", "d/b.txt", "no.txt"]),
    ];
    let log = same(&module, &["lists.example"], answer, &steps).await;
    assert!(log.contains("b.example"), "{log}");
}

/// Git's hash of a file.
fn blob(text: &str) -> String {
    use sha1::Digest;
    let mut hash = sha1::Sha1::new();
    hash.update(format!("blob {}\0{text}", text.len()).as_bytes());
    hex::encode(hash.finalize())
}

/// A repository with a commit at every second step, and a rate limit at the fifth.
fn repository(seen: &Seen, step: usize) -> Reply {
    let head = (step / 2 + 1).to_string().repeat(40);
    let files = [
        ("adblock/pro.txt", format!("||n{}.example^\n", step / 2)),
        ("hosts/pro.txt", "0.0.0.0 same.example\n".to_owned()),
    ];
    let json = |v: Value| Reply::ok(v.to_string()).header("content-type", "application/json");
    let path = seen.path.trim_start_matches("/repos").trim_start_matches("/o/r/");
    match seen.host.as_str() {
        "github.com" => Reply::ok(format!("{:04x}{head} refs/heads/main\n0000", 4 + 40 + 17)),
        "api.github.com" if step == 4 => Reply::status(403)
            .header("x-ratelimit-remaining", "0")
            .header("x-ratelimit-reset", "1797771600"),
        "api.github.com" if path == "commits" => {
            let date = format!("2026-12-{:02}T00:00:00Z", 10 + step);
            json(json!([{"sha": head, "parents": [{"sha": "p"}], "commit": {"committer": {"date": date}}}]))
        }
        "api.github.com" => {
            let entry = |(path, text): &(&str, String)| json!({"path": path, "type": "blob", "mode": "100644", "sha": blob(text)});
            let tree: Vec<Value> = files.iter().map(entry).collect();
            json(json!({"sha": head, "tree": tree, "truncated": false}))
        }
        _ => files
            .iter()
            .find(|(p, _)| path == format!("{head}/{p}"))
            .map_or_else(|| Reply::status(404), |(_, text)| Reply::ok(text.clone())),
    }
}

#[tokio::test]
async fn github() {
    let module = picket_download_github::Module;
    let hosts = ["github.com", "api.github.com", "raw.githubusercontent.com"];
    let config = json!({"owner": "o", "repo": "r", "branch": "main", "token": "ghp_x"});
    let mut one = step(config.clone(), &["adblock/pro.txt", "hosts/pro.txt", "gone.txt"]);
    one.select = vec!["adblock/*".into()];
    let log = same(&module, &hosts, repository, &vec![one; 5]).await;
    assert!(
        log.contains("||n1.example^") && log.contains("rate limited"),
        "{log}"
    );

    let server = TestServer::start(&hosts, |seen| repository(seen, 0)).await;
    let staging = Staging::new();
    let ctx = staging.ctx(&server).with_now(NOW.parse().unwrap(), None);
    let linked = module.history(&ctx, &config, "hosts/pro.txt").await.unwrap();
    assert_eq!(linked.len(), 1);
    let plugin = plugin(&module).await;
    assert_eq!(
        plugin.history(&ctx, &config, "hosts/pro.txt").await.unwrap(),
        linked
    );
}

/// A project with a commit at every second step, and a rate limit at the fifth.
fn project(seen: &Seen, step: usize) -> Reply {
    let changed = format!("||n{}.example^\n", step / 2);
    let files = [
        ("lists/adblock/pro.txt", changed.as_str()),
        ("lists/hosts/pro.txt", "0.0.0.0 same.example\n"),
    ];
    let mut gitlab = fake_gitlab::GitLab::new("group/project", &[]);
    gitlab.commit(u32::try_from(step / 2).unwrap() + 1, &files);
    gitlab.commits = vec![(format!("2026-12-{:02}T00:00:00Z", 10 + step), false)];
    gitlab.token = Some("glpat-x".into());
    gitlab.quota = (step == 4).then_some(0);
    gitlab.answer(seen)
}

#[tokio::test]
async fn gitlab() {
    let module = picket_download_gitlab::Module;
    let config = json!({"project": "group/project", "folder": "lists", "token": "glpat-x"});
    let mut one = step(config.clone(), &["adblock/pro.txt", "hosts/pro.txt", "gone.txt"]);
    one.select = vec!["adblock/*".into()];
    let log = same(&module, &["gitlab.com"], project, &vec![one; 5]).await;
    assert!(
        log.contains("||n1.example^") && log.contains("rate limited"),
        "{log}"
    );

    let server = TestServer::start(&["gitlab.com"], |seen| project(seen, 0)).await;
    let staging = Staging::new();
    let ctx = staging.ctx(&server).with_now(NOW.parse().unwrap(), None);
    let linked = module.history(&ctx, &config, "hosts/pro.txt").await.unwrap();
    assert_eq!(linked.len(), 1);
    let plugin = plugin(&module).await;
    assert_eq!(
        plugin.history(&ctx, &config, "hosts/pro.txt").await.unwrap(),
        linked
    );
}

#[tokio::test]
async fn misp() {
    let answer = |seen: &Seen, _: usize| {
        let body = if seen.path == "/events/index" {
            include_str!("../../../providers/download/misp/src/tests/index.json")
        } else {
            include_str!("../../../providers/download/misp/src/tests/event-2.json")
        };
        Reply::ok(body).header("content-type", "application/json")
    };
    let config = json!({"url": "https://misp.example/", "headers": {"Authorization": "test-key"}});
    let steps = vec![step(config, &["Scanning infrastructure", "gone"]); 2];
    let log = same(&picket_download_misp::Module, &["misp.example"], answer, &steps).await;
    assert!(log.contains("picket-first-seen"), "{log}");
}

#[tokio::test]
async fn emerging_threats() {
    let rules = b"alert dns any any -> any any (msg:\"x\"; dns.query; content:\"a.example\"; sid:1;)\n";
    let archive = gzip(&tar(&[(b"rules/emerging-malware.rules", b'0', rules)]));
    let answer = move |seen: &Seen, _: usize| {
        if seen.path.ends_with("version.txt") {
            Reply::ok("10874\n").header("etag", "\"v\"")
        } else if seen.path.ends_with(".md5") {
            Reply::ok(picket_download_emerging_threats::md5::hex_digest(&archive))
        } else if seen.path.ends_with(".gz") {
            Reply::ok(archive.clone()).header("etag", "\"a\"")
        } else {
            Reply::status(404)
        }
    };
    let steps = vec![step(json!({}), &["rules/emerging-malware.rules", "gone.rules"]); 2];
    let module = picket_download_emerging_threats::Module;
    let log = same(&module, &["rules.emergingthreats.net"], answer, &steps).await;
    assert!(log.contains("alert dns"), "{log}");
}

#[tokio::test]
async fn alphamountain() {
    let csv = include_str!("../../../providers/download/alphamountain_threat_1000/src/tests/list.csv");
    let answer = move |_: &Seen, _: usize| Reply::ok(csv).header("content-type", "text/csv");
    let steps = vec![step(json!({}), &["community-threat-1000"]); 2];
    let module = picket_download_alphamountain::Module;
    let log = same(&module, &["files.alphamountain.ai"], answer, &steps).await;
    assert!(log.contains("rejected_cells"), "{log}");
}

/// Notes when a check gives its slots back.
struct Slots(Arc<Mutex<Vec<&'static str>>>);

#[async_trait::async_trait]
impl WaitSlot for Slots {
    async fn released(&self, wait: BoxFuture<'_, ()>) {
        self.0.lock().unwrap().push("waits");
        wait.await;
        self.0.lock().unwrap().push("waited");
    }
    async fn downloading(&self, download: BoxFuture<'_, ()>) {
        self.0.lock().unwrap().push("downloads");
        download.await;
        self.0.lock().unwrap().push("downloaded");
    }
}

/// All that a context has, seen from the module and from the host.
#[tokio::test]
async fn the_context() {
    let server = TestServer::start(&["lists.example"], |seen| match seen.path.as_str() {
        "/echo" => Reply::ok(seen.body.clone())
            .header("x-many", "one")
            .header("x-many", "two \u{e4}"),
        "/moved" => Reply::status(302).header("location", "/big"),
        _ => Reply::ok("0123456789".repeat(100_000)),
    })
    .await;
    let linked = picket_plugin_tests::asking::Module;
    let plugin = plugin(&linked).await;
    let secret = ("compared".to_owned(), "compared-secret-815".to_owned());
    picket_provider_sdk::secrets::remember_values(&[secret].into());
    let mut seen = vec![];
    for module in [&linked as &dyn DownloadModule, &plugin] {
        server.clear();
        let staging = Staging::new();
        let store = MemoryStore::new();
        let clock = ManualClock::new(NOW.parse().unwrap());
        clock.set_synced(false);
        let slots = Arc::new(Mutex::new(vec![]));
        let pauses = Arc::new(Mutex::new(vec![]));
        let noted = pauses.clone();
        let message = SqsMessage::new("m-1", "{\"list\": \"\u{1}\"}", clock.now())
            .with_attr("raw", SqsAttribute::binary(vec![0, 255]));
        let ctx = staging
            .ctx(&server)
            .with_clock(clock.clone())
            .with_slot(Slots(slots.clone()))
            .with_store(store.provider("p"))
            .with_sqs(SqsDelivery {
                messages: vec![message],
                truncated: false,
            })
            .with_new_files(NewFiles {
                wanted: Arc::new(|f| f != "old.txt"),
                most: 7,
            })
            .with_cooldown_gate(CooldownGate {
                held: Arc::new(|| None),
                pause: Arc::new(move |until| noted.lock().unwrap().push(until)),
            });
        let feeds = [FileCheck {
            file: "made".into(),
            last: Some(LastRun {
                updated_at: clock.now(),
                version: "v0".into(),
                state: json!({"a": null}),
            }),
        }];
        let state = json!({"before": [1, 2]});
        let config = json!({"a": "\u{1f600}", "key": "compared-secret-815"});
        let check = module
            .check(&ctx, &config, Some(&state), &feeds, &["*".into()])
            .await;
        let check = check.unwrap();
        let mut log = vec![format!("{:#} {:?}", check.state, check.listing)];
        log.push(format!("{} {:?}", check.forget_listing, check.state_after_edit));
        for (file, outcome) in check.files {
            log.push(match outcome {
                Ok(CheckOutcome::Changed {
                    file: list,
                    change_times,
                    method,
                    state,
                    ..
                }) => {
                    let text = std::fs::read(list.path()).unwrap();
                    format!(
                        "{file} {} {} {change_times:?} {method} {state}",
                        text.len(),
                        list.blake3()
                    )
                }
                Ok(same) => format!("{file} {same:?}"),
                Err(e) => format!("{file} failed: {e}"),
            });
        }
        log.push(format!("scratch {}", ctx.scratch_given()));
        log.push(format!(
            "{:?} {:?}",
            ctx.take_cooldown(),
            ctx.take_listing_incomplete()
        ));
        log.push(format!(
            "{:?} {:?}",
            slots.lock().unwrap(),
            pauses.lock().unwrap()
        ));
        log.push(format!("{:?}", server.seen()));
        for (config, file) in [
            (json!({}), "made"),
            (json!({}), "other"),
            (json!({"fail": true}), "made"),
        ] {
            let history = module.history(&ctx, &config, file).await;
            let limited = |e: &anyhow::Error| e.is::<picket_download::CheckError>();
            log.push(format!(
                "{:?} {:?}",
                history.as_ref().map_err(|e| format!("{e:#}")),
                history.as_ref().err().map(limited)
            ));
        }
        for task in ["renew", "other"] {
            log.push(format!(
                "{:?}",
                module
                    .maintain(&ctx, &config, task)
                    .await
                    .map_err(|e| format!("{e:#}"))
            ));
        }
        let kept = store.provider("p").secret("renewed").await.unwrap().unwrap();
        log.push(kept.value);
        seen.push(log);
    }
    let [a, b] = seen.try_into().unwrap();
    assert!(a[0].contains("the key ${secret:compared} is wrong"), "{}", a[0]);
    for (a, b) in a.iter().zip(&b) {
        assert_eq!(a, b);
    }
    assert!(a[0].contains("two") && a[0].contains("[0, 255]"), "{}", a[0]);
}

/// No room on the disk is an error of the write that asked, in the host's words.
#[tokio::test]
async fn no_room() {
    let bench = common::Bench::new(|_| Reply::ok("a.example\n")).await;
    let full = || std::io::Error::new(std::io::ErrorKind::StorageFull, "the disk has 3 MiB free");
    let ctx = bench.ctx().with_room(Arc::new(move |_| Err(full())));
    let feeds = [FileCheck {
        file: "domains.txt".into(),
        last: None,
    }];
    let config = json!({"url": LIST});
    let linked = reference_download::Example;
    let linked = linked.check(&ctx, &config, None, &feeds, &[]).await;
    let plugin = program("example_list")
        .check(&ctx, &config, None, &feeds, &[])
        .await;
    let e = plugin.unwrap_err().to_string();
    assert!(
        e.starts_with("cannot write the staged file: the disk has 3 MiB free"),
        "{e}"
    );
    assert_eq!(e, linked.unwrap_err().to_string());

    // A task that needs no disk goes on.
    let store = MemoryStore::new();
    let ctx = ctx.with_store(store.provider("p"));
    let done = program("asking").maintain(&ctx, &json!({}), "renew").await;
    done.unwrap();
}
