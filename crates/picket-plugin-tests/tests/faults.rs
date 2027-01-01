//! Plugins that fail: the call gets an error that says why, and nothing of the plugin is left.
#![allow(clippy::unwrap_used, clippy::expect_used, reason = "test code")]

mod common;

use std::io::{BufRead, BufReader, Write};
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use common::{Bench, program};
use picket_download::plugin::Declined;
use picket_download::plugin::Runner;
use picket_download::process::usage::{Taken, Usage};
use picket_download::{CheckError, Ctx, FileCheck, NewFiles, ProviderCheck};
use picket_provider_sdk::plugin::messages::{
    Context, Hello, Job, MAX_TO_HOST, PROTOCOL, Question, ToHost, ToPlugin, frame, read,
};
use picket_provider_sdk::testkit::{Reply, Staging, checked};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// The processes with these ids, separated by commas.
fn open(pids: &str) -> Vec<OwnedFd> {
    let open = |pid: &str| {
        let pid = Pid::from_raw(pid.parse().unwrap()).unwrap();
        pidfd_open(pid, PidfdFlags::NONBLOCK).unwrap()
    };
    pids.split(',').map(open).collect()
}

/// Follows the processes that a plugin tells the test's server of.
struct Processes(mpsc::UnboundedReceiver<Vec<OwnedFd>>);

impl Processes {
    /// A bench whose server hears of them. Other requests wait for ever.
    async fn bench() -> (Bench, Self) {
        let (tx, rx) = mpsc::unbounded_channel();
        let bench = Bench::new(move |seen| {
            let Some(pids) = seen.path.strip_prefix("/pids/") else {
                return Reply::ok("").held(&CancellationToken::new());
            };
            tx.send(open(pids)).unwrap();
            Reply::ok("")
        })
        .await;
        (bench, Self(rx))
    }

    /// Those of the next check, which run now.
    async fn next(&mut self) -> Vec<OwnedFd> {
        self.0.recv().await.unwrap()
    }
}

/// Waits until each has ended.
async fn ended(processes: Vec<OwnedFd>) {
    let wait = move || {
        let minute = Timespec::try_from(Duration::from_secs(60)).unwrap();
        for p in &processes {
            let ended = poll(&mut [PollFd::new(p, PollFlags::IN)], Some(&minute)).unwrap();
            assert_eq!(ended, 1, "a process is left");
        }
    };
    tokio::task::spawn_blocking(wait).await.unwrap();
}

async fn check(name: &str, ctx: &Ctx, fault: &str) -> Result<ProviderCheck, CheckError> {
    let feeds = ["list", "other"].map(|f| FileCheck {
        file: f.into(),
        last: None,
    });
    let config = json!({"fault": fault});
    program(name).check(ctx, &config, None, &feeds, &[]).await
}

async fn error(bench: &Bench, name: &str, fault: &str) -> String {
    let ctx = bench.ctx();
    let e = check(name, &ctx, fault).await.unwrap_err().to_string();
    drop(ctx);
    bench.emptied().await;
    e
}

#[tokio::test]
async fn an_end_without_a_result() {
    let bench = Bench::new(|_| Reply::ok("")).await;
    for (fault, why) in [
        ("panic", "the plugin panicked. Its log ends with: "),
        ("busy panic", "the plugin panicked. Its log ends with: "),
        ("abort", "the plugin crashed (signal 6)"),
        ("exit", "the plugin ended without a result (exit status: 3)"),
        ("memory", "the plugin used more than 512 MiB of memory"),
    ] {
        let e = error(&bench, "faulty", fault).await;
        assert!(e.starts_with(why), "{fault}: {e}");
    }
    let e = error(&bench, "faulty", "panic").await;
    assert!(e.contains("a panic in the check"), "{e}");
    let e = error(&bench, "faulty", "long error").await;
    assert!(e.starts_with("ää") && e.len() < 2100, "{}", e.len());
    // An error has room for the last lines only.
    let e = error(&bench, "faulty", "long lines").await;
    assert_eq!(
        e,
        "the plugin ended without a result (exit status: 3). Its log ends with: the last line"
    );
    let e = error(&bench, "ends", "").await;
    assert_eq!(
        e,
        "the plugin ended without a result (exit status: 3). Its log ends with: version `GLIBC_2.99' not found"
    );
    // The next check is as good as ever.
    for fault in ["", "busy"] {
        let mut good = check("faulty", &bench.ctx(), fault).await.unwrap();
        assert_eq!(checked(good.files.remove(0).1).1, "half a list\n");
    }
}

/// The host is done with a list, and removes it, before it looks at the next one.
#[tokio::test]
async fn one_list_for_two_files_is_there_for_both() {
    let bench = Bench::new(|_| Reply::ok("")).await;
    let ctx = bench.ctx();
    let both = check("faulty", &ctx, "one for both").await.unwrap();
    assert_eq!(both.files.len(), 2);
    for (file, outcome) in both.files {
        assert_eq!(checked(outcome).1, "half a list\n", "{file}");
    }
    drop(ctx);
    bench.emptied().await;
}

#[tokio::test]
async fn something_that_is_not_a_message() {
    let bench = Bench::new(|_| Reply::ok("").held(&CancellationToken::new())).await;
    for (name, fault, why) in [
        ("text", "", "the file isn't a Picket plugin"),
        ("rubbish", "", "the plugin sent something that isn't a message"),
        (
            "unknown",
            "",
            "the plugin sent a message that can't be read: unknown variant `Dance`",
        ),
        ("cut", "", "the plugin ended without a result (exit status: 0)"),
        ("another_job", "", "the plugin gave the result of another job"),
        (
            "faulty",
            "greedy",
            "the plugin asked for more than 256 things at once",
        ),
        (
            "faulty",
            "heavy",
            "the plugin sent more than 32 MiB of questions at once",
        ),
    ] {
        let e = error(&bench, name, fault).await;
        assert!(e.starts_with(why), "{name} {fault}: {e}");
    }
    let e = error(&bench, "older", "").await;
    let older = format!("version {} of", PROTOCOL - 1);
    assert!(e.contains(&older) && e.contains("build it again"), "{e}");
    let e = program("older").describe_module().await.unwrap_err();
    assert!(e.contains("build it again"), "{e}");
}

/// The clock is paused, so it goes on as soon as nothing else happens.
#[tokio::test(start_paused = true)]
async fn a_plugin_that_says_nothing() {
    let e = program("silent").describe_module().await.unwrap_err();
    assert!(e.contains("time") || e.contains("said nothing"), "{e}");
}

#[tokio::test]
async fn a_cancelled_or_dropped_check_ends_its_processes() {
    let (bench, mut processes) = Processes::bench().await;
    for (fault, running) in [("hang", 1), ("spin", 1), ("child", 2)] {
        for cancelled in [true, false] {
            let ctx = bench.ctx();
            let (cancel, log_end) = (ctx.cancel.clone(), ctx.log_end().clone());
            let mut job = tokio::spawn(async move { check("faulty", &ctx, fault).await });
            let p = tokio::select! {
                p = processes.next() => p,
                end = &mut job => panic!("{fault}: {end:?}"),
            };
            assert_eq!(p.len(), running);
            if fault == "hang" {
                // What a host adds to its error when it ends the check at the deadline.
                common::until("the log", || !log_end.to_string().is_empty()).await;
                assert_eq!(log_end.to_string(), ". Its log ends with: about to hang");
            }
            if cancelled {
                cancel.cancel();
                assert_eq!(job.await.unwrap().unwrap_err().to_string(), "cancelled");
            } else {
                // As at the check's deadline.
                job.abort();
                assert!(job.await.unwrap_err().is_cancelled());
            }
            ended(p).await;
            bench.emptied().await;
        }
    }
}

/// A killed host leaves only closed pipes, the log's too. The plugin ends with them, and so does what it started, also while the
/// module is busy.
#[tokio::test]
async fn a_killed_host() {
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    for (fault, running) in [("child", 2), ("spin untold", 1)] {
        let staging = Staging::new();
        let mut plugin = Command::new(common::link("faulty"))
            .current_dir(staging.path())
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (mut to, mut from) = (plugin.stdin.take().unwrap(), plugin.stdout.take().unwrap());
        let mut log = plugin.stderr.take().unwrap();
        read::<Hello>(&mut from, MAX_TO_HOST).unwrap();
        let mut say = |message: ToPlugin| to.write_all(&frame(&message, &[]).unwrap()).unwrap();
        let ctx = Context {
            provider: "p".into(),
            max_download: 1 << 20,
            now: "2026-12-20T10:00:00Z".parse().unwrap(),
            last_ok: None,
            new_files: None,
            sqs: None,
            secrets: [].into(),
        };
        say(ToPlugin::Job(Box::new(Job::Check {
            ctx,
            config: json!({"fault": fault}),
            state: None,
            feeds: vec![],
            select: vec![],
        })));
        let processes = loop {
            let (ToHost::Ask { id, question }, _) = read(&mut from, MAX_TO_HOST).unwrap() else {
                panic!("not a question");
            };
            let answer = match question {
                Question::Http(request) => {
                    let url = request.with_body(Bytes::new()).unwrap().request.url;
                    break open(url.path().trim_start_matches("/pids/"));
                }
                Question::SecretNames => {
                    say(ToPlugin::Answer {
                        id,
                        answer: json!({"Ok": []}),
                    });
                    let mut lines = BufReader::new(&mut log).lines();
                    assert_eq!(lines.next().unwrap().unwrap(), "spinning");
                    break open(&plugin.id().to_string());
                }
                Question::Now => json!({"now": "2026-12-20T10:00:00Z", "synced": true}),
                // No pause, and room on the disk.
                _ => Value::Null,
            };
            say(ToPlugin::Answer { id, answer });
        };
        assert_eq!(processes.len(), running);
        drop((log, to, from));
        ended(processes).await;
        let wait = tokio::task::spawn_blocking(move || plugin.wait());
        wait.await.unwrap().unwrap();
    }
}

/// One that reads nothing, and one that sends without end.
#[tokio::test]
async fn a_channel_that_is_stuck_or_never_ends() {
    let bench = Bench::new(|_| Reply::ok("")).await;
    for name in ["deaf", "endless"] {
        let mut ctx = bench.ctx();
        ctx.provider_id = "p".repeat(1 << 20);
        let job = check(name, &ctx, "");
        let e = tokio::time::timeout(Duration::from_millis(300), job).await;
        assert!(e.is_err(), "{name}");
        drop(ctx);
        bench.emptied().await;
    }
}

#[tokio::test]
async fn a_process_that_leaves_a_child_behind() {
    let (bench, mut processes) = Processes::bench().await;
    let e = error(&bench, "faulty", "orphan").await;
    assert!(
        e.starts_with("the plugin ended without a result (exit status: 0)"),
        "{e}"
    );
    let p = processes.next().await;
    assert_eq!(p.len(), 2);
    ended(p).await;
}

#[tokio::test]
async fn wrong_results() {
    let bench = Bench::new(|_| Reply::ok("")).await;
    for (fault, why) in [
        ("a link", "a list that isn't a file of the size it says"),
        ("a folder", "a list that isn't a file of the size it says"),
        ("another size", "a list that isn't a file of the size it says"),
        (
            "no file",
            "a list that can't be read: No such file or directory (os error 2)",
        ),
        ("twice", "the file \"list\" twice"),
        ("another file", "the file \"no such\", which nobody asked for"),
    ] {
        let e = error(&bench, "faulty", fault).await;
        assert_eq!(e, format!("the plugin's result has {why}"), "{fault}");
    }
    // New files: as many as the host takes.
    let config = json!({"fault": "twice"});
    for (most, why) in [
        (0, "more new files than the 0 that Picket takes"),
        (1, "the file \"list\" twice"),
    ] {
        let wanted = Arc::new(|_: &str| true);
        let ctx = bench.ctx().with_new_files(NewFiles { wanted, most });
        let e = program("faulty").check(&ctx, &config, None, &[], &[]).await;
        assert_eq!(
            e.unwrap_err().to_string(),
            format!("the plugin's result has {why}")
        );
    }
}

#[tokio::test]
async fn a_description_that_fails() {
    for (fault, why, refused) in [
        ("panic", "the plugin panicked", false),
        ("refuse", "fault: not this one", true),
    ] {
        let e = program("faulty")
            .describe(&json!({"fault": fault}))
            .await
            .unwrap_err();
        assert!(e.to_string().starts_with(why), "{fault}: {e}");
        assert_eq!(matches!(e, Declined::Refused(_)), refused, "{fault}");
    }
    let config = json!({"fault": "hang"});
    let plugin = program("faulty");
    let described = tokio::time::timeout(Duration::from_millis(300), plugin.describe(&config));
    assert!(described.await.is_err());
}

/// What it prints reaches the host's log, not the channel, and without secrets.
#[tokio::test]
async fn the_log() {
    let bench = Bench::new(|_| Reply::ok("")).await;
    let ctx = bench.ctx();
    let (plugin, lines) = common::listened("faulty");
    let texts = || {
        lines
            .lock()
            .unwrap()
            .iter()
            .map(|l| l.0.clone())
            .collect::<Vec<_>>()
    };
    let run = async |config: Value| plugin.check(&ctx, &config, None, &[], &[]).await;
    run(json!({"fault": "prints"})).await.unwrap_err();
    // Its log is read beside its result.
    common::until("the log", || texts().len() == 2).await;
    assert_eq!(texts(), ["on stdout", "on stderr"]);

    let secret = "plugin-log-secret-4711";
    picket_provider_sdk::secrets::remember_values(&[("key".to_owned(), secret.to_owned())].into());
    run(json!({"fault": "prints a secret", "secret": secret}))
        .await
        .unwrap_err();
    common::until("the next line", || texts().len() == 3).await;
    let log = texts();
    assert!(!log[2].contains("plugin"), "{}", log[2]);
    assert!(log[2].starts_with("...."), "{}", log[2]);

    let e = run(json!({"fault": "prints without end"})).await.unwrap_err();
    assert!(
        e.to_string()
            .ends_with("line 19998 / line 19999 / (a line over 64 KiB is left out)"),
        "{e}"
    );
    // The first hundred of a minute, and that there are more.
    let log = texts();
    assert_eq!((log.len(), log[102].as_str()), (3 + 101, "line 99"));
    assert_eq!(log[103], "(more lines, which aren't logged)");
}

/// The CPU time and memory of a run count once, though nobody looked while it lived.
#[tokio::test]
async fn what_a_run_used() {
    let bench = Bench::new(|_| Reply::ok("")).await;
    let ctx = bench.ctx();
    let usage = Arc::new(Usage::default());
    let plugin = program("faulty");
    plugin.count_in(usage.clone());
    assert_eq!(usage.take(), Taken::default());

    // Killed while it computes, on several threads.
    let spins = json!({"fault": "spin"});
    let check = plugin.check(&ctx, &spins, None, &[], &[]);
    assert!(
        tokio::time::timeout(Duration::from_millis(1500), check)
            .await
            .is_err()
    );
    let used = usage.take();
    assert!(used.cpu_ms > 0 && used.memory > 100_000, "{used:?}");
    assert_eq!(usage.take(), Taken::default(), "it is over");

    // One that ends by itself, before a second is over.
    let prints = json!({"fault": "prints without end"});
    plugin.check(&ctx, &prints, None, &[], &[]).await.unwrap_err();
    // The kernel counts the CPU time in steps of 10 ms, and this can take less.
    assert!(usage.take().memory > 0);
    assert_eq!(usage.take(), Taken::default());
}

/// It gets nothing of the host's: no variables, no open files, no rights, but limits.
#[tokio::test]
async fn the_surroundings() {
    let bench = Bench::new(|_| Reply::ok("")).await;
    let _open = std::fs::File::create(bench.staging.path().join("open.txt")).unwrap();
    // The server's sockets among them.
    let here = picket_plugin_tests::faulty::open_files();
    let found = check("faulty", &bench.ctx(), "surroundings").await.unwrap().state;
    let mut env: Vec<&str> = found["env"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        // In a coverage build the plugin's own profiling sets it at its start.
        .filter(|v| *v != "__LLVM_PROFILE_RT_INIT_ONCE")
        .collect();
    env.sort_unstable();
    assert_eq!(env, ["MALLOC_ARENA_MAX", "TMPDIR"]);
    let files = found["files"].as_str().unwrap();
    let own = |f: &&str| f.contains("open.txt") || f.starts_with("socket:");
    let here: Vec<&str> = here.lines().filter(own).collect();
    assert!(here.len() > 2, "{here:?}");
    assert!(here.iter().all(|f| !files.contains(f)), "{here:?} {files}");
    let line = |text: &str, start: &str| -> Vec<String> {
        let line = text.lines().find_map(|l| l.strip_prefix(start)).unwrap();
        line.split_whitespace().map(str::to_owned).collect()
    };
    let limits = found["limits"].as_str().unwrap();
    assert_eq!(line(limits, "Max data size")[..2], ["536870912", "536870912"]);
    assert_eq!(line(limits, "Max core file size")[..2], ["1", "1"]);
    let status = found["status"].as_str().unwrap();
    assert_eq!(line(status, "CapPrm:"), ["0000000000000000"]);
    assert_eq!(line(status, "CapAmb:"), ["0000000000000000"]);
    assert_eq!(found["oom"], "1000");
    assert_eq!(found["child oom"], "1000");

    // The temporary folder is the working directory, also when the host's staging folder is a relative path.
    assert_eq!(found["tmp"], true);
    let up: PathBuf = std::env::current_dir()
        .unwrap()
        .components()
        .skip(1)
        .map(|_| "..")
        .collect();
    let staging = up.join(bench.staging.path().strip_prefix("/").unwrap());
    let ctx = Ctx::new(
        bench.server.client(),
        "p",
        &staging,
        100,
        CancellationToken::new(),
    );
    let found = check("faulty", &ctx, "surroundings").await.unwrap().state;
    assert_eq!(found["tmp"], true);
}

#[tokio::test]
async fn a_file_that_cannot_run() {
    let dir = Staging::new();
    let path = dir.path().join("plugin");
    let start = async || {
        let plugin = picket_download::process::Program::new(&path);
        plugin.describe_module().await.unwrap_err()
    };
    assert_eq!(
        start().await,
        "the plugin can't be started: No such file or directory (os error 2)"
    );
    std::fs::write(&path, "\x7fELF of another processor").unwrap();
    assert_eq!(
        start().await,
        "the plugin can't be started: Permission denied (os error 13)"
    );
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o700);
    std::fs::set_permissions(&path, mode).unwrap();
    assert_eq!(
        start().await,
        "the plugin isn't a program for this machine's processor"
    );
}
