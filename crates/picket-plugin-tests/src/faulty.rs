//! What a plugin can do wrong.

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;

use picket_provider_sdk::download::{
    CheckError, CheckOutcome, Ctx, DownloadModule, FileCheck, Normalized, ProviderCheck, Req, StagedFile,
};
use picket_provider_sdk::lookup::{Answer, Verdict};
use picket_provider_sdk::plugin::messages::{
    Hello, Lookups, MAX_TO_PLUGIN, Outcome, PROTOCOL, ToHost, ToPlugin,
};
use picket_provider_sdk::plugin::messages::{frame, read};
use serde_json::{Value, json};

/// A module that does what its config's `fault` says.
pub struct Module;

/// Tells the test's server the process ids, so that the test can follow them.
async fn tell(ctx: &Ctx, child: Option<u32>) -> Result<(), CheckError> {
    let mut path = format!("https://lists.example/pids/{}", std::process::id());
    if let Some(child) = child {
        write!(path, ",{child}").map_err(anyhow::Error::from)?;
    }
    ctx.send(Req::get(path.parse().map_err(anyhow::Error::from)?))
        .await?;
    Ok(())
}

/// Keeps every thread that runs the module's work busy.
fn spin() {
    for _ in 0..8 {
        tokio::spawn(async { while true_forever() {} });
    }
    while true_forever() {}
}

fn true_forever() -> bool {
    std::hint::black_box(true)
}

fn fill_memory() -> Vec<Vec<u8>> {
    (0..1024).map(|_| vec![1; 16 << 20]).collect()
}

fn start_child() -> std::io::Result<u32> {
    // It outlives this process if nobody ends it.
    Command::new("/bin/sleep")
        .arg("600")
        .stdin(Stdio::null())
        .spawn()
        .map(|c| c.id())
}

/// The open files of this process.
pub fn open_files() -> String {
    let files = std::fs::read_dir("/proc/self/fd").into_iter().flatten().flatten();
    let files = files.filter_map(|f| std::fs::read_link(f.path()).ok());
    files.map(|f| format!("{}\n", f.display())).collect()
}

fn surroundings() -> std::io::Result<Value> {
    let env: Vec<_> = std::env::vars().map(|(name, _)| name).collect();
    let read = |file: &str| std::fs::read_to_string(format!("/proc/self/{file}"));
    let (limits, status, oom) = (read("limits")?, read("status")?, read("oom_score_adj")?);
    let oom = oom.trim();
    // A program that a module starts has the same place in the queue.
    let child = Command::new("/bin/cat")
        .arg("/proc/self/oom_score_adj")
        .output()?;
    let child = String::from_utf8_lossy(&child.stdout).trim().to_owned();
    let tmp = std::env::temp_dir().canonicalize()? == std::env::current_dir()?;
    Ok(
        json!({"env": env, "files": open_files(), "limits": limits, "status": status, "oom": oom, "child oom": child, "tmp": tmp}),
    )
}

#[async_trait::async_trait]
impl DownloadModule for Module {
    fn id(&self) -> &'static str {
        "faulty"
    }
    fn config_schema(&self) -> schemars::Schema {
        schemars::json_schema!({"type": "object"})
    }
    fn location(&self, _: &Value) -> String {
        String::new()
    }
    fn normalize_config(&self, config: &Value) -> Result<Normalized, String> {
        match config["fault"].as_str() {
            Some("panic") => panic!("a panic over the settings"),
            Some("hang") => std::thread::sleep(Duration::from_secs(600)),
            Some("refuse") => return Err("fault: not this one".into()),
            _ => {}
        }
        Ok(Normalized {
            config: config.clone(),
            notice: None,
        })
    }

    async fn check(
        &self,
        ctx: &Ctx,
        config: &Value,
        _: Option<&Value>,
        _: &[FileCheck],
        _: &[String],
    ) -> Result<ProviderCheck, CheckError> {
        // Half a file, for whoever cleans up.
        let mut list = ctx.stage_file().await?;
        list.write(b"half a list\n").await?;
        let fault = config["fault"].as_str().unwrap_or_default();
        match fault {
            "panic" => panic!("a panic in the check"),
            "abort" => std::process::abort(),
            // Blocking work that never ends, left behind by a check that succeeds or panics.
            "busy" | "busy panic" => {
                tokio::task::spawn_blocking(|| std::thread::sleep(Duration::from_secs(600)));
                // It has begun: a runtime drops what hasn't.
                tokio::task::spawn_blocking(|| ())
                    .await
                    .map_err(anyhow::Error::from)?;
                assert!(fault == "busy", "a panic beside blocking work");
            }
            "exit" => std::process::exit(3),
            "hang" => {
                eprintln!("about to hang");
                tell(ctx, None).await?;
                std::future::pending::<()>().await;
            }
            "spin" => {
                tell(ctx, None).await?;
                spin();
            }
            // For a test that is the host itself: this is the last question.
            "spin untold" => {
                ctx.store().secret_names().await.map_err(anyhow::Error::from)?;
                eprintln!("spinning");
                spin();
            }
            "memory" => drop(fill_memory()),
            "child" => {
                let child = start_child().map_err(anyhow::Error::from)?;
                tell(ctx, Some(child)).await?;
                std::future::pending::<()>().await;
            }
            "orphan" => {
                let child = start_child().map_err(anyhow::Error::from)?;
                tell(ctx, Some(child)).await?;
                std::process::exit(0);
            }
            // More questions at once than a host answers.
            "greedy" => {
                let url: url::Url = "https://lists.example/held"
                    .parse()
                    .map_err(anyhow::Error::from)?;
                let all = (0..300).map(|_| ctx.http.send(Req::get(url.clone())));
                futures_util::future::join_all(all).await;
            }
            // Few, but large.
            "heavy" => {
                let url: url::Url = "https://lists.example/held"
                    .parse()
                    .map_err(anyhow::Error::from)?;
                let body: Vec<u8> = vec![0; 9 << 20];
                let all = (0..4).map(|_| ctx.http.send(Req::post(url.clone(), body.clone().into())));
                futures_util::future::join_all(all).await;
            }
            "long error" => return Err(anyhow::anyhow!("{}", "ä".repeat(1 << 20)).into()),
            "long lines" => {
                eprintln!("{}", "x".repeat(400));
                eprintln!("the last line");
                std::process::exit(3);
            }
            "prints" => {
                println!("on stdout");
                eprintln!("on stderr");
            }
            "prints a secret" => {
                let secret = config["secret"].as_str().unwrap_or_default();
                // In two writes, and just where a line is cut.
                let (a, b) = secret.split_at(secret.len() / 2);
                eprint!("{}{a}", ".".repeat(490));
                eprintln!("{b}");
                return Err(anyhow::anyhow!("refused").into());
            }
            "prints without end" => {
                let mut err = std::io::stderr().lock();
                for n in 0..20_000 {
                    writeln!(err, "line {n}").map_err(anyhow::Error::from)?;
                }
                for _ in 0..200 {
                    err.write_all(&[b'x'; 4096]).map_err(anyhow::Error::from)?;
                }
                std::process::exit(3);
            }
            "surroundings" => {
                return Ok(ProviderCheck {
                    state: surroundings().map_err(anyhow::Error::from)?,
                    ..Default::default()
                });
            }
            _ => {}
        }
        let file = list.finish().await?;
        let mut files = vec![result("list", spoilt(fault, file)?, ctx)];
        if fault == "one for both" {
            let (_, first) = &files[0];
            if let Ok(CheckOutcome::Changed { file, .. }) = first {
                files.push(result("other", file.clone(), ctx));
            }
        }
        if fault == "twice" {
            files.push(("list".into(), Err(CheckError::Missing)));
        }
        if fault == "another file" {
            files = vec![("no such".into(), Err(CheckError::Missing))];
        }
        Ok(ProviderCheck {
            files,
            ..Default::default()
        })
    }
}

fn result(name: &str, file: StagedFile, ctx: &Ctx) -> (String, Result<CheckOutcome, CheckError>) {
    let outcome = CheckOutcome::downloaded(file, None, ctx.now, Value::Null);
    (name.into(), Ok(outcome))
}

/// Does to a finished list what `fault` says.
fn spoilt(fault: &str, file: StagedFile) -> Result<StagedFile, CheckError> {
    let path = file.path();
    let done = match fault {
        "a link" => std::fs::remove_file(path).and_then(|()| std::os::unix::fs::symlink("/etc/passwd", path)),
        "a folder" => std::fs::remove_file(path).and_then(|()| std::fs::create_dir(path)),
        "another size" => std::fs::write(path, "shorter"),
        "no file" => std::fs::remove_file(path),
        _ => Ok(()),
    };
    done.map_err(anyhow::Error::from)?;
    Ok(file)
}

/// Programs that don't keep to the protocol from their start, or after they got their job.
pub fn without_the_sdk(name: &str) -> ExitCode {
    let hello = |protocol| {
        frame(
            &Hello {
                picket_plugin: protocol,
            },
            &[],
        )
        .unwrap_or_default()
    };
    let say = |bytes: &[u8]| {
        let mut out = std::io::stdout();
        if out.write_all(bytes).and_then(|()| out.flush()).is_err() {
            std::process::exit(1);
        }
    };
    let job = || read::<ToPlugin>(&mut std::io::stdin(), MAX_TO_PLUGIN).is_ok();
    let until_the_end = || {
        // The host closes its end only by its own end.
        std::io::stdin().read_to_end(&mut Vec::new()).ok();
        ExitCode::SUCCESS
    };
    match name {
        "silent" => {}
        "text" => say(b"Hello, I am a program that knows nothing of plugins.\n"),
        "older" => say(&hello(PROTOCOL - 1)),
        "ends" => {
            eprintln!("version `GLIBC_2.99' not found");
            return ExitCode::from(3);
        }
        // It never reads, so its job doesn't fit into the pipe.
        "deaf" => {
            say(&hello(PROTOCOL));
            loop {
                std::thread::park();
            }
        }
        "rubbish" => {
            say(&hello(PROTOCOL));
            job();
            say(b"Hello, I am a module!\n");
        }
        "unknown" => {
            say(&hello(PROTOCOL));
            job();
            say(&frame(&json!({"Dance": 1}), &[]).unwrap_or_default());
        }
        "cut" => {
            say(&hello(PROTOCOL));
            job();
            say(&[200, 0, 0, 0, 0, 0, 0, 0, b'{']);
            return ExitCode::SUCCESS;
        }
        "another_job" => {
            say(&hello(PROTOCOL));
            job();
            let done = ToHost::Done(Box::new(Outcome::Maintain(Ok(()))));
            say(&frame(&done, &[]).unwrap_or_default());
        }
        // Lookups. The name says how the answer to it is wrong.
        "wrong_answers" => {
            say(&hello(PROTOCOL));
            let found = |call, name: &str| {
                let answer = Answer {
                    verdict: Verdict::Clean,
                    detail: None,
                };
                let answers = Ok(vec![(name.to_owned(), answer)]);
                say(&frame(&ToHost::Found { call, answers }, &[]).unwrap_or_default());
            };
            while let Ok((message, ..)) = read::<ToPlugin>(&mut std::io::stdin(), MAX_TO_PLUGIN) {
                let ToPlugin::Lookups(Lookups::Call { call, names, .. }) = message else {
                    continue;
                };
                match names[0].as_str() {
                    "another-name.test" => found(call, "nobody-asked.test"),
                    "another-call.test" => {
                        found(call + 1000, "another-call.test");
                        found(call, "another-call.test");
                    }
                    name => {
                        found(call, name);
                        found(call, "again.test");
                    }
                }
            }
        }
        "endless" => {
            say(&hello(PROTOCOL));
            job();
            let question = frame(&json!({"Over": {"id": 7}}), &[]).unwrap_or_default();
            loop {
                say(&question);
            }
        }
        _ => return ExitCode::FAILURE,
    }
    until_the_end()
}
