//! The runner's commands against the SDK's test server, with the reference modules of
//! `fixtures/provider-workspace` registered as a module author's runner registers them, and the
//! built-in `http` module.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    clippy::let_underscore_must_use,
    reason = "test code"
)]

mod proxy;
mod sqs;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use clap::Parser;
use picket_core::modules::Catalogues;
use picket_provider_run::{Cli, Runner};
use picket_provider_sdk::testkit::{Reply, Seen, TestServer};
use serde_json::{Value, json};

/// The built-in modules and the reference modules, as `fixtures/provider-workspace/runner`
/// registers them.
fn modules() -> Catalogues {
    let mut modules = Catalogues::default();
    Arc::make_mut(&mut modules.downloads)
        .register(Arc::new(reference_download::Example))
        .unwrap();
    Arc::make_mut(&mut modules.lookups)
        .register_module::<reference_lookup::Example>()
        .unwrap();
    modules
}

/// A runner reaching `srv` under its host names, reading secrets from `env`.
fn runner(srv: &TestServer, env: &[(&str, &str)]) -> Runner {
    let env: BTreeMap<String, OsString> = env.iter().map(|(k, v)| ((*k).to_owned(), (*v).into())).collect();
    Runner::new(modules())
        .with_http_options(picket_download::testkit::http_options(srv))
        .with_env(Arc::new(move |k| env.get(k).cloned()))
}

/// Runs `args` and returns what it printed, or its error.
async fn run(r: &Runner, args: &[&str]) -> Result<String, String> {
    let cli = Cli::try_parse_from(std::iter::once("picket-provider-run").chain(args.iter().copied()))
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    let result = r.run(cli.command, &mut out).await;
    let text = String::from_utf8(out).unwrap();
    match result {
        Ok(()) => Ok(text),
        Err(e) => Err(format!("{text}error: {e:#}")),
    }
}

fn write_json(dir: &Path, name: &str, v: &Value) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, serde_json::to_vec(v).unwrap()).unwrap();
    p
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[tokio::test]
async fn check_runs_a_module_that_depends_on_the_sdk_alone() {
    let srv = TestServer::start(&["lists.example"], |_| {
        Reply::ok("! a list\none.example\ntwo.example\n").header("etag", "\"v1\"")
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let cfg = write_json(
        dir.path(),
        "cfg.json",
        &json!({
            "config": {"url": "https://lists.example/domains.txt"},
            "files": [{"file": "domains.txt", "format": "plain"}]
        }),
    );
    let out = run(
        &runner(&srv, &[]),
        &[
            "check",
            "--module",
            "example_list",
            "--config",
            s(&cfg),
            "--stage-dir",
            s(dir.path()),
        ],
    )
    .await
    .unwrap();
    assert!(out.starts_with("route: direct\n"), "{out}");
    assert!(
        out.contains("file domains.txt: changed\n  version: \"v1\"\n"),
        "{out}"
    );
    assert!(out.contains("(33 bytes, 3 lines)"), "{out}");
    let staged = out
        .lines()
        .find_map(|l| l.trim().strip_prefix("staged: "))
        .unwrap();
    let staged = staged.split(" (").next().unwrap();
    assert_eq!(
        std::fs::read_to_string(staged).unwrap(),
        "! a list\none.example\ntwo.example\n",
        "a checked file stays where it is printed"
    );
    assert_eq!(srv.seen()[0].path, "/domains.txt");

    // A file the provider doesn't have, and a module that doesn't exist.
    let cfg = write_json(
        dir.path(),
        "other.json",
        &json!({"config": {"url": "https://lists.example/domains.txt"}, "files": [{"file": "other.txt"}]}),
    );
    let out = run(
        &runner(&srv, &[]),
        &["check", "--module", "example_list", "--config", s(&cfg)],
    )
    .await
    .unwrap();
    assert!(out.contains("file other.txt: missing"), "{out}");
    let err = run(
        &runner(&srv, &[]),
        &["check", "--module", "nope", "--config", s(&cfg)],
    )
    .await
    .unwrap_err();
    assert!(err.contains("\"nope\" is not a download module"), "{err}");
}

/// The body the list server answers, and its ETag.
type Body = Arc<Mutex<(String, String)>>;

async fn list_server(body: Body) -> TestServer {
    TestServer::start(&["lists.example"], move |seen| {
        let (text, etag) = body.lock().unwrap().clone();
        if seen.header("if-none-match") == Some(etag.as_str()) {
            return Reply::status(304).header("etag", &etag);
        }
        Reply::ok(text).header("etag", &etag)
    })
    .await
}

/// The export of `file`, as (date, line) pairs.
async fn exported(r: &Runner, db: &Path, file: &str, extra: &[&str]) -> Vec<(String, String)> {
    let mut args = vec!["export", "--db", s(db), "--file", file];
    args.extend_from_slice(extra);
    let text = run(r, &args).await.unwrap();
    let mut date = String::new();
    let mut out = Vec::new();
    for l in text.lines() {
        if let Some(d) = l.strip_prefix("! picket-first-seen: ") {
            date = d.to_owned();
        } else {
            out.push((date.clone(), l.to_owned()));
        }
    }
    assert!(text.ends_with("! picket-first-seen: none\n"), "{text}");
    out
}

#[tokio::test]
async fn collect_keeps_first_seen_dates_across_restarts_and_absences() {
    let body: Body = Arc::new(Mutex::new(("a.example\nb.example\n".into(), "\"1\"".into())));
    let srv = list_server(body.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("x.sqlite");
    // The built-in `http` module, with conditional requests.
    let cfg = write_json(
        dir.path(),
        "cfg.json",
        &json!({
            "config": {"url": "https://lists.example/list.txt"},
            "files": [{"file": "response", "format": "plain"}]
        }),
    );
    let collect = ["collect", "--module", "http", "--config", s(&cfg), "--db", s(&db)];
    // Each run is a new process, as after a restart.
    let out = run(&runner(&srv, &[]), &collect).await.unwrap();
    assert!(out.contains("response: changed, 2 lines (2 new)"), "{out}");
    let first = exported(&runner(&srv, &[]), &db, "response", &[]).await;
    let first_date = first[0].0.clone();

    // Unchanged: after a restart the module's state and the file's version are back, so its
    // one conditional request gets the server's 304 (a first check would probe again).
    srv.clear();
    let out = run(&runner(&srv, &[]), &collect).await.unwrap();
    assert!(out.contains("response: unchanged"), "{out}");
    let seen = srv.seen();
    assert_eq!(
        seen.len(),
        1,
        "{:?}",
        seen.iter().map(|r| &r.headers).collect::<Vec<_>>()
    );
    assert_eq!(seen[0].header("if-none-match"), Some("\"1\""));

    // a.example leaves, then comes back: it keeps its first date.
    *body.lock().unwrap() = ("b.example\nc.example\n".into(), "\"2\"".into());
    let out = run(&runner(&srv, &[]), &collect).await.unwrap();
    assert!(out.contains("response: changed, 2 lines (1 new)"), "{out}");
    *body.lock().unwrap() = ("a.example\nc.example\n".into(), "\"3\"".into());
    run(&runner(&srv, &[]), &collect).await.unwrap();
    let all = exported(&runner(&srv, &[]), &db, "response", &[]).await;
    let date_of = |l: &str| all.iter().find(|(_, x)| x == l).unwrap().0.clone();
    assert_eq!(date_of("a.example"), first_date);
    assert_eq!(date_of("b.example"), first_date);
    assert!(date_of("c.example") > first_date);
    assert_eq!(all.len(), 3);

    // b.example was last listed by the third run; a and c are on the current list.
    let current = exported(
        &runner(&srv, &[]),
        &db,
        "response",
        &["--seen-since", &first_date],
    )
    .await;
    assert_eq!(current.len(), 3, "everything was seen since the first run");
    let conn = rusqlite::Connection::open(&db).unwrap();
    let latest: String = conn
        .query_row("SELECT seen_at FROM files WHERE name = 'response'", [], |r| {
            r.get(0)
        })
        .unwrap();
    let current = exported(&runner(&srv, &[]), &db, "response", &["--seen-since", &latest]).await;
    let lines: Vec<&str> = current.iter().map(|(_, l)| l.as_str()).collect();
    assert_eq!(lines, ["a.example", "c.example"]);
    let outcomes: Vec<String> = conn
        .prepare("SELECT outcome FROM runs ORDER BY id")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(outcomes, ["changed", "unchanged", "changed", "changed"]);

    // An import dates history only: a.example, imported with today's date, stays on the current
    // list that the next unchanged check confirms.
    let today = dir.path().join("today.txt");
    std::fs::write(&today, "a.example\nimported.example\n").unwrap();
    let now = jiff::Timestamp::now().to_string();
    run(
        &runner(&srv, &[]),
        &[
            "import",
            "--db",
            s(&db),
            "--file",
            "response",
            "--format",
            "plain",
            "--first-seen",
            &now,
            s(&today),
        ],
    )
    .await
    .unwrap();
    let out = run(&runner(&srv, &[]), &collect).await.unwrap();
    assert!(out.contains("response: unchanged"), "{out}");
    let latest: String = conn
        .query_row("SELECT seen_at FROM files WHERE name = 'response'", [], |r| {
            r.get(0)
        })
        .unwrap();
    let current = exported(&runner(&srv, &[]), &db, "response", &["--seen-since", &latest]).await;
    let lines: Vec<&str> = current.iter().map(|(_, l)| l.as_str()).collect();
    assert_eq!(lines, ["a.example", "c.example"]);

    // Another module's checks never go into this file.
    let err = run(
        &runner(&srv, &[]),
        &[
            "collect",
            "--module",
            "example_list",
            "--config",
            s(&cfg),
            "--db",
            s(&db),
        ],
    )
    .await
    .unwrap_err();
    assert!(err.contains("config") || err.contains("module"), "{err}");
}

#[tokio::test]
async fn collect_refuses_a_misp_warninglist_file_before_binding_or_downloading_it() {
    let srv = TestServer::start(&["lists.example"], |_| {
        Reply::ok("a.example\nb.example\n").header("etag", "\"v1\"")
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("x.sqlite");
    let config = json!({"url": "https://lists.example/domains.txt"});
    // A supported file beside one the runner can't keep line by line.
    let cfg = write_json(
        dir.path(),
        "mixed.json",
        &json!({
            "config": config,
            "files": [
                {"file": "other.txt", "format": "plain"},
                {"file": "domains.txt", "format": "misp-warninglist"}
            ]
        }),
    );
    let err = run(
        &runner(&srv, &[]),
        &[
            "collect",
            "--module",
            "example_list",
            "--config",
            s(&cfg),
            "--db",
            s(&db),
        ],
    )
    .await
    .unwrap_err();
    assert!(
        err.contains("file \"domains.txt\": misp-warninglist files aren't line-based"),
        "{err}"
    );
    assert!(srv.seen().is_empty(), "nothing is downloaded");
    assert!(!db.exists(), "nothing is bound");

    // `check` keeps no state, so it still checks the file.
    let out = run(
        &runner(&srv, &[]),
        &[
            "check",
            "--module",
            "example_list",
            "--config",
            s(&cfg),
            "--stage-dir",
            s(dir.path()),
        ],
    )
    .await
    .unwrap();
    assert!(out.contains("file domains.txt: changed"), "{out}");
    assert!(!db.exists(), "check binds nothing");

    // The same files as supported formats collect into the same database.
    let cfg = write_json(
        dir.path(),
        "cfg.json",
        &json!({
            "config": config,
            "files": [
                {"file": "other.txt", "format": "plain"},
                {"file": "domains.txt", "format": "plain"}
            ]
        }),
    );
    let out = run(
        &runner(&srv, &[]),
        &[
            "collect",
            "--module",
            "example_list",
            "--config",
            s(&cfg),
            "--db",
            s(&db),
        ],
    )
    .await
    .unwrap();
    assert!(out.contains("domains.txt: changed, 2 lines (2 new)"), "{out}");
    let lines: Vec<String> = exported(&runner(&srv, &[]), &db, "domains.txt", &[])
        .await
        .into_iter()
        .map(|(_, l)| l)
        .collect();
    assert_eq!(lines, ["a.example", "b.example"]);
}

/// Selects one file by default, as a MISP warninglist, and is never checked.
struct DefaultWarninglist;

#[async_trait::async_trait]
impl picket_download::DownloadModule for DefaultWarninglist {
    fn id(&self) -> &'static str {
        "default_warninglist"
    }
    fn config_schema(&self) -> schemars::Schema {
        schemars::schema_for!(Value)
    }
    fn location(&self, _: &Value) -> String {
        "https://lists.example/".to_owned()
    }
    fn default_files(&self) -> Vec<(String, Value)> {
        vec![("list.json".into(), json!({"format": "misp-warninglist"}))]
    }
    fn normalize_config(&self, cfg: &Value) -> Result<picket_download::Normalized, String> {
        Ok(picket_download::Normalized {
            config: cfg.clone(),
            notice: None,
        })
    }
    async fn check(
        &self,
        _: &picket_download::Ctx,
        _: &Value,
        _: Option<&Value>,
        _: &[picket_download::FileCheck],
        _: &[String],
    ) -> Result<picket_download::ProviderCheck, picket_download::CheckError> {
        Err(anyhow::anyhow!("collect checks no file it can't keep").into())
    }
}

/// A module's default file is refused like a configured one, before the database is opened.
#[tokio::test]
async fn collect_refuses_a_default_misp_warninglist_file_before_binding_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut modules = modules();
    Arc::make_mut(&mut modules.downloads)
        .register(Arc::new(DefaultWarninglist))
        .unwrap();
    let r = Runner::new(modules);
    let cfg = write_json(dir.path(), "cfg.json", &json!({"config": {}}));
    let db = dir.path().join("x.sqlite");
    let args = [
        "collect",
        "--module",
        "default_warninglist",
        "--config",
        s(&cfg),
        "--db",
        s(&db),
    ];
    let err = run(&r, &args).await.unwrap_err();
    assert!(
        err.contains("file \"list.json\": misp-warninglist files aren't line-based"),
        "{err}"
    );
    assert!(!db.exists(), "nothing is bound");
}

#[tokio::test]
async fn a_check_through_a_proxy_reports_its_route() {
    let srv = TestServer::start(&["lists.example"], |_| Reply::ok("one.example\n")).await;
    let dir = tempfile::tempdir().unwrap();
    for (kind, protocol) in [(proxy::Kind::Socks5, "socks5"), (proxy::Kind::Http, "http")] {
        let p = proxy::Proxy::start(kind).await;
        // Through a proxy the destination's name goes to the proxy, which connects it to the
        // test server's port.
        let cfg = write_json(
            dir.path(),
            "cfg.json",
            &json!({
                "config": {"url": format!("https://lists.example:{}/domains.txt", srv.addr.port())},
                "files": [{"file": "domains.txt"}],
                "proxy": {"id": "corp", "name": "Corp", "protocol": protocol, "address": p.addr.to_string()}
            }),
        );
        let out = run(
            &runner(&srv, &[]),
            &[
                "check",
                "--module",
                "example_list",
                "--config",
                s(&cfg),
                "--stage-dir",
                s(dir.path()),
            ],
        )
        .await
        .unwrap();
        assert!(
            out.starts_with(&format!("route: {protocol} {} (proxy corp)\n", p.addr)),
            "{out}"
        );
        assert!(out.contains("file domains.txt: changed"), "{out}");
        assert_eq!(p.tunnels(), [format!("lists.example:{}", srv.addr.port())]);
    }
}

#[tokio::test]
async fn secrets_come_from_the_environment_and_are_never_kept() {
    const TOKEN: &str = "tok-3f9a1c77e2b4d5";
    let srv = TestServer::start(&["lists.example"], |seen| {
        if seen.header("authorization") == Some(&format!("Bearer {TOKEN}")) {
            Reply::ok("one.example\n")
        } else {
            Reply::status(401)
        }
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("x.sqlite");
    let token_file = dir.path().join("token");
    std::fs::write(&token_file, format!("Bearer {TOKEN}\n")).unwrap();
    let cfg = write_json(
        dir.path(),
        "cfg.json",
        &json!({
            "config": {
                "url": "https://lists.example/list.txt",
                "headers": {"Authorization": "${secret:api_token}"}
            },
            "files": [{"file": "response", "format": "plain"}]
        }),
    );
    let collect = ["collect", "--module", "http", "--config", s(&cfg), "--db", s(&db)];

    // A reference without a value stops start-up, naming it.
    let err = run(&runner(&srv, &[]), &collect).await.unwrap_err();
    assert!(err.contains("${secret:api_token}"), "{err}");
    assert!(err.contains("PICKET_SECRET_API_TOKEN"), "{err}");

    let mut printed = String::new();
    for env in [
        [("PICKET_SECRET_API_TOKEN", format!("Bearer {TOKEN}"))],
        [("PICKET_SECRET_API_TOKEN_FILE", s(&token_file).to_owned())],
    ] {
        let env: Vec<(&str, &str)> = env.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let out = run(&runner(&srv, &env), &collect).await.unwrap();
        assert!(out.contains("response: "), "{out}");
        printed.push_str(&out);
        printed.push_str(
            &exported(&runner(&srv, &env), &db, "response", &[])
                .await
                .iter()
                .map(|(d, l)| format!("{d} {l}\n"))
                .collect::<String>(),
        );
    }
    assert!(
        srv.seen()
            .iter()
            .all(|r| r.header("authorization") == Some(&format!("Bearer {TOKEN}"))),
        "both sources give the value"
    );
    // A failing check's error, too.
    let bad = runner(
        &srv,
        &[("PICKET_SECRET_API_TOKEN", "Bearer wrong-value-0123456789")],
    );
    let out = run(&bad, &collect).await.unwrap();
    assert!(out.contains("response: failed"), "{out}");
    printed.push_str(&out);

    assert!(!printed.contains(TOKEN), "{printed}");
    assert!(!printed.contains("wrong-value-0123456789"), "{printed}");
    drop(
        rusqlite::Connection::open(&db)
            .unwrap()
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)"),
    );
    for f in std::fs::read_dir(dir.path()).unwrap() {
        let f = f.unwrap().path();
        if f == token_file {
            continue;
        }
        let bytes = std::fs::read(&f).unwrap_or_default();
        assert!(
            !bytes.windows(TOKEN.len()).any(|w| w == TOKEN.as_bytes()),
            "{} holds the secret",
            f.display()
        );
    }
}

/// A Suricata export says what each line gives. The database keeps that, so the export made from it
/// doesn't turn a signature into rules, or an entry's short line into a signature.
#[tokio::test]
async fn a_suricata_export_keeps_what_its_lines_give() {
    let srv = TestServer::start(&["lists.example"], |_| Reply::status(404)).await;
    let r = runner(&srv, &[]);
    let dir = tempfile::tempdir().unwrap();
    let (db, list) = (dir.path().join("x.sqlite"), dir.path().join("et.txt"));
    let rule = |address: &str, sid: u32| format!("alert ip {address} any -> any any (sid:{sid};)\n");
    let marked = [
        "# picket-first-seen: 2021-06-01T00:00:00.000000Z\n",
        &rule("192.0.2.1", 1),
        "# picket-gives: rules\n",
        &rule("192.0.2.2", 2),
        "# picket-gives: signature\n",
        &rule("[192.0.2.2,192.0.2.3]", 2),
        "# picket-gives: both\n# picket-first-seen: none\n",
    ]
    .concat();
    std::fs::write(&list, &marked).unwrap();
    let args = [
        "import",
        "--db",
        s(&db),
        "--file",
        "et",
        "--format",
        "suricata",
        s(&list),
    ];
    for new in [3, 0] {
        let out = run(&r, &args).await.unwrap();
        assert_eq!(out, format!("imported 3 lines into et ({new} new)\n"));
        let text = run(&r, &["export", "--db", s(&db), "--file", "et"])
            .await
            .unwrap();
        assert_eq!(text, marked);
    }
}

/// A rule its publisher ships commented out is kept: core stores it as a disabled signature. Other
/// comments aren't.
#[tokio::test]
async fn a_disabled_suricata_rule_is_kept() {
    let srv = TestServer::start(&["lists.example"], |_| Reply::status(404)).await;
    let r = runner(&srv, &[]);
    let dir = tempfile::tempdir().unwrap();
    let (db, list) = (dir.path().join("x.sqlite"), dir.path().join("et.txt"));
    let dated = "# picket-first-seen: 2021-06-01T00:00:00.000000Z\n";
    let rules = "# alert ip 192.0.2.1 any -> any any (sid:1;)\nalert ip 192.0.2.2 any -> any any (sid:2;)\n";
    std::fs::write(&list, format!("{dated}# Emerging rules\n{rules}")).unwrap();
    let args = [
        "import",
        "--db",
        s(&db),
        "--file",
        "et",
        "--format",
        "suricata",
        s(&list),
    ];
    assert_eq!(
        run(&r, &args).await.unwrap(),
        "imported 2 lines into et (2 new)\n"
    );
    let text = run(&r, &["export", "--db", s(&db), "--file", "et"])
        .await
        .unwrap();
    assert_eq!(text, format!("{dated}{rules}# picket-first-seen: none\n"));
}

#[tokio::test]
async fn import_takes_dates_from_directives_or_the_command_and_the_earliest_wins() {
    let srv = TestServer::start(&["lists.example"], |_| Reply::status(404)).await;
    let r = runner(&srv, &[]);
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("x.sqlite");
    let plain = dir.path().join("old.txt");
    std::fs::write(&plain, "# an old list\nold.example\nboth.example\n").unwrap();
    let import = async |extra: &[&str], path: &Path| {
        let mut args = vec![
            "import",
            "--db",
            s(&db),
            "--file",
            "domains.txt",
            "--format",
            "plain",
        ];
        args.extend_from_slice(extra);
        args.push(s(path));
        run(&r, &args).await
    };

    // No date at all: refused, and nothing is written.
    let err = import(&[], &plain).await.unwrap_err();
    assert!(err.contains("--first-seen"), "{err}");
    let err = run(&r, &["export", "--db", s(&db), "--file", "domains.txt"])
        .await
        .unwrap_err();
    assert!(err.contains("no file \"domains.txt\""), "{err}");

    let out = import(&["--first-seen", "2022-03-01"], &plain).await.unwrap();
    assert_eq!(out, "imported 2 lines into domains.txt (2 new)\n");

    // A Picket file export: its directives date its lines; a later date doesn't move an earlier
    // one, an earlier one does.
    let export = dir.path().join("export.txt");
    std::fs::write(
        &export,
        "! picket-feed-export: 1\n! feed: example\n! picket-first-seen: 2021-06-01T00:00:00Z\nboth.example\n\
         ! picket-first-seen: 2023-01-01\nold.example\nnew.example\n! picket-first-seen: none\n",
    )
    .unwrap();
    let err = import(&[], &export).await;
    assert!(err.is_ok(), "every line has a directive: {err:?}");
    let got = exported(&r, &db, "domains.txt", &[]).await;
    assert_eq!(
        got,
        [
            ("2021-06-01T00:00:00.000000Z".into(), "both.example".into()),
            ("2022-03-01T00:00:00.000000Z".into(), "old.example".into()),
            ("2023-01-01T00:00:00.000000Z".into(), "new.example".into()),
        ]
    );
    // The same load again changes nothing; a file of another format is refused.
    let out = import(&[], &export).await.unwrap();
    assert!(out.ends_with("(0 new)\n"), "{out}");
    let err = run(
        &r,
        &[
            "import",
            "--db",
            s(&db),
            "--file",
            "domains.txt",
            "--format",
            "hosts",
            "--first-seen",
            "2020-01-01",
            s(&plain),
        ],
    )
    .await
    .unwrap_err();
    assert!(err.contains("kept as plain"), "{err}");

    // `--since` and `--until` split the history.
    let early = exported(&r, &db, "domains.txt", &["--until", "2022-03-01"]).await;
    assert_eq!(early.len(), 1);
    let late = exported(&r, &db, "domains.txt", &["--since", "2022-03-01"]).await;
    assert_eq!(late.len(), 2);

    // What core's feed import reads (apps/picket-core/tests/feeds/provider_run.rs).
    let text = run(&r, &["export", "--db", s(&db), "--file", "domains.txt"])
        .await
        .unwrap();
    assert_eq!(
        text,
        std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/provider-run/export.txt"
        ))
        .unwrap()
    );
}

#[tokio::test]
async fn adblock_rules_inside_conditionals_are_not_kept() {
    let srv = TestServer::start(&["lists.example"], |_| Reply::status(404)).await;
    let r = runner(&srv, &[]);
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("x.sqlite");
    let list = dir.path().join("ads.txt");
    std::fs::write(
        &list,
        "[Adblock Plus 2.0]\n||a.example^\n!#if env_mobile\n//#endif\n||m.example^\n!#endif\n//#if false\n||b.example^\n",
    )
    .unwrap();
    run(
        &r,
        &[
            "import",
            "--db",
            s(&db),
            "--file",
            "ads",
            "--format",
            "adblock",
            "--first-seen",
            "2024-01-01",
            s(&list),
        ],
    )
    .await
    .unwrap();
    let lines: Vec<String> = exported(&r, &db, "ads", &[])
        .await
        .into_iter()
        .map(|(_, l)| l)
        .collect();
    // Only a `!` starts a directive.
    assert_eq!(lines, ["[Adblock Plus 2.0]", "||a.example^", "||b.example^"]);
}

#[tokio::test]
async fn configs_with_a_credential_in_clear_or_clashing_secret_names_are_refused() {
    let srv = TestServer::start(&["lists.example"], |_| Reply::ok("x.example\n")).await;
    let dir = tempfile::tempdir().unwrap();
    let cfg = write_json(
        dir.path(),
        "cfg.json",
        &json!({"config": {"url": "https://lists.example/list.txt?apikey=0123456789abcdef"}}),
    );
    let err = run(
        &runner(&srv, &[]),
        &["check", "--module", "http", "--config", s(&cfg)],
    )
    .await
    .unwrap_err();
    assert!(err.contains("may hold a credential in clear"), "{err}");
    assert!(!err.contains("0123456789abcdef"), "{err}");

    // A plain header follows a redirect to another host, so it holds no secret.
    let cfg = write_json(
        dir.path(),
        "cfg.json",
        &json!({"config": {
            "url": "https://lists.example/list.txt",
            "headers": {"User-Agent": "picket ${secret:token}"}
        }}),
    );
    let err = run(
        &runner(&srv, &[("PICKET_SECRET_TOKEN", "value-1234567890")]),
        &["check", "--module", "http", "--config", s(&cfg)],
    )
    .await
    .unwrap_err();
    assert!(
        err.contains("config.headers.User-Agent is sent across redirects"),
        "{err}"
    );
    assert!(srv.seen().is_empty(), "nothing was fetched");

    let cfg = write_json(
        dir.path(),
        "cfg.json",
        &json!({"config": {
            "url": "https://lists.example/list.txt",
            "headers": {"Authorization": "${secret:api-key}", "X-Key": "${secret:api_key}"}
        }}),
    );
    let err = run(
        &runner(&srv, &[("PICKET_SECRET_API_KEY", "value-1234567890")]),
        &["check", "--module", "http", "--config", s(&cfg)],
    )
    .await
    .unwrap_err();
    assert!(err.contains("both read PICKET_SECRET_API_KEY"), "{err}");
}

#[tokio::test]
async fn lookup_and_selftest_run_a_lookup_module() {
    let srv = TestServer::start(&["api.example"], |seen| {
        if seen.header("x-api-key") != Some("key-5a7e0c19") {
            return Reply::status(401);
        }
        let verdict = if seen.path.ends_with("/blocked.example") {
            "block"
        } else {
            "clean"
        };
        Reply::ok(format!(r#"{{"verdict":"{verdict}"}}"#))
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let cfg = write_json(
        dir.path(),
        "cfg.json",
        &json!({"config": {"url": "https://api.example/v1/", "key": "${secret:key}"}}),
    );
    let r = runner(&srv, &[("PICKET_SECRET_KEY", "key-5a7e0c19")]);
    let out = run(
        &r,
        &[
            "lookup",
            "--module",
            "example_lookup",
            "--config",
            s(&cfg),
            "fine.example",
            "blocked.example",
        ],
    )
    .await
    .unwrap();
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[0], "route: direct");
    assert!(lines[1].starts_with("fine.example: clean in "), "{out}");
    assert!(
        lines[2].starts_with("blocked.example: block (listed) in "),
        "{out}"
    );
    assert_eq!(srv.seen()[0].path, "/v1/fine.example");

    let out = run(
        &r,
        &["selftest", "--module", "example_lookup", "--config", s(&cfg)],
    )
    .await
    .unwrap();
    assert!(
        out.contains("self-test blocked.example: expected block, got block (listed) in "),
        "{out}"
    );
    assert!(out.ends_with(": pass\n"), "{out}");

    // A wrong key: each lookup fails, and so does the command.
    let bad = runner(&srv, &[("PICKET_SECRET_KEY", "wrong-key-77")]);
    let err = run(
        &bad,
        &[
            "lookup",
            "--module",
            "example_lookup",
            "--config",
            s(&cfg),
            "fine.example",
        ],
    )
    .await
    .unwrap_err();
    assert!(err.contains("fine.example: failed: HTTP 401"), "{err}");
    let err = run(
        &bad,
        &["selftest", "--module", "example_lookup", "--config", s(&cfg)],
    )
    .await
    .unwrap_err();
    assert!(err.contains("the self-test failed"), "{err}");
}

/// Trades the refresh token it keeps (seeded from the secret its config names) at the token
/// endpoint for the next one, in a `renew` task each check schedules to run at once.
struct Rotating;

#[async_trait::async_trait]
impl picket_download::DownloadModule for Rotating {
    fn id(&self) -> &'static str {
        "rotating"
    }
    fn config_schema(&self) -> schemars::Schema {
        schemars::schema_for!(Value)
    }
    fn location(&self, cfg: &Value) -> String {
        cfg["url"].as_str().unwrap_or_default().to_owned()
    }
    fn fixed_file(&self) -> Option<&'static str> {
        Some("response")
    }
    fn normalize_config(&self, cfg: &Value) -> Result<picket_download::Normalized, String> {
        Ok(picket_download::Normalized {
            config: cfg.clone(),
            notice: None,
        })
    }
    async fn check(
        &self,
        ctx: &picket_download::Ctx,
        cfg: &Value,
        _: Option<&Value>,
        feeds: &[picket_download::FileCheck],
        _: &[String],
    ) -> Result<picket_download::ProviderCheck, picket_download::CheckError> {
        use picket_download::store::{Expect, Schedule, StoreError};
        let fail = |e: StoreError| picket_download::CheckError::Failed(e.into());
        let store = ctx.store();
        let seed = cfg["refresh_token"].as_str().unwrap_or_default();
        match store.put_secret("refresh", seed, Expect::Absent).await {
            Ok(_) | Err(StoreError::Conflict { .. }) => {}
            Err(e) => return Err(fail(e)),
        }
        store
            .schedule("renew", Schedule::once(ctx.now))
            .await
            .map_err(fail)?;
        Ok(picket_download::ProviderCheck {
            state: json!({}),
            files: feeds
                .iter()
                .map(|f| {
                    let unchanged = picket_download::CheckOutcome::Unchanged {
                        state: None,
                        observed: vec![],
                        bytes: 0,
                        method: "probe",
                    };
                    (f.file.clone(), Ok(unchanged))
                })
                .collect(),
            ..Default::default()
        })
    }
    async fn maintain(&self, ctx: &picket_download::Ctx, cfg: &Value, task: &str) -> anyhow::Result<()> {
        use picket_download::store::Expect;
        anyhow::ensure!(task == "renew", "no task {task:?}");
        let store = ctx.store();
        let old = store
            .secret("refresh")
            .await?
            .ok_or_else(|| anyhow::anyhow!("no token"))?;
        let url = picket_download::http::check_url(cfg["url"].as_str().unwrap_or_default())
            .map_err(anyhow::Error::msg)?;
        let req =
            picket_download::Req::get(url).credential("authorization", &format!("Bearer {}", old.value))?;
        let next = ctx.http.send(req).await?.bytes_limited(1024).await?;
        let next = String::from_utf8(next.to_vec())?;
        store
            .put_secret("refresh", next.trim(), Expect::Version(old.version))
            .await?;
        Ok(())
    }
}

/// `collect` keeps the provider's own secrets and tasks in its database, sealed with the
/// `secrets.key` beside it, and runs a task due once its check is done; a second run (a restart)
/// trades the token the first one saved.
#[tokio::test]
async fn collect_runs_maintenance_and_keeps_rotated_secrets_across_restarts() {
    let issued = Arc::new(Mutex::new(0u32));
    let n = issued.clone();
    let srv = TestServer::start(&["auth.example"], move |_| {
        let mut n = n.lock().unwrap();
        *n += 1;
        Reply::ok(format!("rotated-token-{:04}", *n))
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let cfg = write_json(
        dir.path(),
        "cfg.json",
        &json!({"config": {"url": "https://auth.example/token", "refresh_token": "${secret:seed}"}}),
    );
    let db = dir.path().join("x.sqlite");
    let mut modules = modules();
    Arc::make_mut(&mut modules.downloads)
        .register(Arc::new(Rotating))
        .unwrap();
    let env: BTreeMap<String, OsString> =
        [("PICKET_SECRET_SEED".to_owned(), "administrator-seed".into())].into();
    let r = Runner::new(modules)
        .with_http_options(picket_download::testkit::http_options(&srv))
        .with_env(Arc::new(move |k| env.get(k).cloned()));
    let args = [
        "collect",
        "--module",
        "rotating",
        "--config",
        s(&cfg),
        "--db",
        s(&db),
    ];

    let out = run(&r, &args).await.unwrap();
    assert!(out.contains("maintenance renew: ok"), "{out}");
    let bearers = || -> Vec<String> {
        srv.seen()
            .iter()
            .map(|s| s.header("authorization").unwrap_or_default().to_owned())
            .collect()
    };
    assert_eq!(bearers(), ["Bearer administrator-seed"]);
    assert!(dir.path().join("secrets.key").exists());
    let c = rusqlite::Connection::open(&db).unwrap();
    let sealed: Vec<u8> = c
        .query_row(
            "SELECT value_enc FROM provider_secrets WHERE name = 'refresh'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!sealed.windows(13).any(|w| w == b"rotated-token"));
    // The one-time task is done.
    let tasks: i64 = c
        .query_row("SELECT count(*) FROM provider_tasks", [], |r| r.get(0))
        .unwrap();
    assert_eq!(tasks, 0);
    drop(c);

    let out = run(&r, &args).await.unwrap();
    assert!(out.contains("maintenance renew: ok"), "{out}");
    assert_eq!(
        bearers(),
        ["Bearer administrator-seed", "Bearer rotated-token-0001"]
    );
}

/// Has no route to its source: the whole check fails with `RouteUnavailable`, or with
/// `"per_file": true` in its config each file does.
struct Unroutable;

#[async_trait::async_trait]
impl picket_download::DownloadModule for Unroutable {
    fn id(&self) -> &'static str {
        "unroutable"
    }
    fn config_schema(&self) -> schemars::Schema {
        schemars::schema_for!(Value)
    }
    fn location(&self, _: &Value) -> String {
        "https://unroutable.example/".to_owned()
    }
    fn fixed_file(&self) -> Option<&'static str> {
        Some("response")
    }
    fn normalize_config(&self, cfg: &Value) -> Result<picket_download::Normalized, String> {
        Ok(picket_download::Normalized {
            config: cfg.clone(),
            notice: None,
        })
    }
    async fn check(
        &self,
        _: &picket_download::Ctx,
        cfg: &Value,
        _: Option<&Value>,
        feeds: &[picket_download::FileCheck],
        _: &[String],
    ) -> Result<picket_download::ProviderCheck, picket_download::CheckError> {
        use picket_download::CheckError;
        let unavailable = || CheckError::RouteUnavailable("no route to the source".into());
        if cfg["per_file"] != true {
            return Err(unavailable());
        }
        let files = feeds.iter().map(|f| (f.file.clone(), Err(unavailable())));
        Ok(picket_download::ProviderCheck {
            state: json!({}),
            files: files.collect(),
            ..Default::default()
        })
    }
}

/// A check that finds no route to its source, for the whole provider or for a file, is recorded
/// as `route-unavailable` and `collect` carries on.
#[tokio::test]
async fn collect_records_a_route_unavailable_check() {
    let dir = tempfile::tempdir().unwrap();
    let mut modules = modules();
    Arc::make_mut(&mut modules.downloads)
        .register(Arc::new(Unroutable))
        .unwrap();
    let r = Runner::new(modules);
    for (name, per_file) in [("provider", false), ("file", true)] {
        let cfg = write_json(
            dir.path(),
            &format!("{name}.json"),
            &json!({"config": {"per_file": per_file}}),
        );
        let db = dir.path().join(format!("{name}.sqlite"));
        let args = [
            "collect",
            "--module",
            "unroutable",
            "--config",
            s(&cfg),
            "--db",
            s(&db),
        ];
        let out = run(&r, &args).await.unwrap();
        assert!(
            out.contains("response: route-unavailable: no route to the source"),
            "{name}: {out}"
        );
        let c = rusqlite::Connection::open(&db).unwrap();
        let runs: (String, String, String) = c
            .query_row("SELECT file, outcome, error FROM runs", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        assert_eq!(
            runs,
            (
                "response".to_owned(),
                "route-unavailable".to_owned(),
                "no route to the source".to_owned(),
            ),
            "{name}"
        );
    }
}

#[tokio::test]
async fn collect_takes_the_first_seen_dates_a_download_gives() {
    let body: Body = Arc::new(Mutex::new((
        "# picket-first-seen: 2021-06-01\nold.example\n# picket-first-seen: none\nnew.example\n\
         # picket-first-seen: 2999-01-01\nfuture.example\n# picket-first-seen: soon\nunreadable.example\n"
            .into(),
        "\"1\"".into(),
    )));
    let srv = list_server(body.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("x.sqlite");
    let cfg = write_json(
        dir.path(),
        "cfg.json",
        &json!({
            "config": {"url": "https://lists.example/list.txt"},
            "files": [{"file": "response", "format": "plain"}]
        }),
    );
    let collect = ["collect", "--module", "http", "--config", s(&cfg), "--db", s(&db)];
    run(&runner(&srv, &[]), &collect).await.unwrap();
    let all = exported(&runner(&srv, &[]), &db, "response", &[]).await;
    let date_of = |all: &[(String, String)], l: &str| all.iter().find(|(_, x)| x == l).unwrap().0.clone();
    assert_eq!(date_of(&all, "old.example"), "2021-06-01T00:00:00.000000Z");
    // `none`, an unreadable date and a future one: the check's time.
    let now = date_of(&all, "new.example");
    assert!(now.as_str() > "2026", "{now}");
    assert_eq!(date_of(&all, "future.example"), now);
    assert_eq!(date_of(&all, "unreadable.example"), now);

    // A later date never moves a line's first date.
    *body.lock().unwrap() = (
        "# picket-first-seen: 2022-01-01\nold.example\n".into(),
        "\"2\"".into(),
    );
    run(&runner(&srv, &[]), &collect).await.unwrap();
    let all = exported(&runner(&srv, &[]), &db, "response", &[]).await;
    assert_eq!(date_of(&all, "old.example"), "2021-06-01T00:00:00.000000Z");
}

#[tokio::test]
async fn a_misp_provider_lists_its_events_and_keeps_each_attributes_date() {
    const UUID: &str = "5e6b322a-9f80-4e2f-9f2a-1c0d2b3a4f01";
    let index = json!([{"id": "2", "uuid": UUID, "info": "Scanning  infrastructure", "timestamp": "1797674400", "published": false}]);
    let event = json!({"Event": {"uuid": UUID, "timestamp": "1797674400", "Attribute": [
        {"type": "ip-dst", "to_ids": true, "timestamp": "1797672600", "value": "203.0.113.253"},
        {"type": "domain", "to_ids": true, "timestamp": "1797672600",
         "first_seen": "2026-11-01T08:00:00.000000+00:00", "value": "evil.example"}
    ]}});
    let srv = TestServer::start(&["misp.example"], move |seen| {
        if seen.header("authorization") != Some("k-misp-test") {
            return Reply::status(403);
        }
        match seen.path.as_str() {
            "/events/index" => Reply::ok(index.to_string()).header("content-type", "application/json"),
            p if p == format!("/events/view/{UUID}") => {
                Reply::ok(event.to_string()).header("content-type", "application/json")
            }
            _ => Reply::status(404),
        }
    })
    .await;
    let env = [("PICKET_SECRET_MISP_KEY", "k-misp-test")];
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("misp.sqlite");
    let config = json!({"url": "https://misp.example", "headers": {"Authorization": "${secret:misp_key}"}});

    // Without `files`, `check` lists the events by title; `collect` needs files.
    let cfg = write_json(dir.path(), "list.json", &json!({"config": config}));
    let out = run(
        &runner(&srv, &env),
        &["check", "--module", "misp", "--config", s(&cfg)],
    )
    .await
    .unwrap();
    assert!(
        out.contains(
            "listed 1 files (name those to check in the config's `files`):\n  Scanning infrastructure\n"
        ),
        "{out}"
    );
    let e = run(
        &runner(&srv, &env),
        &["collect", "--module", "misp", "--config", s(&cfg), "--db", s(&db)],
    )
    .await
    .unwrap_err();
    assert!(e.contains("name the files to collect"), "{e}");

    // One event: each value keeps its attribute's date.
    let cfg = write_json(
        dir.path(),
        "cfg.json",
        &json!({"config": config, "files": [{"file": "Scanning infrastructure"}]}),
    );
    let out = run(
        &runner(&srv, &env),
        &["collect", "--module", "misp", "--config", s(&cfg), "--db", s(&db)],
    )
    .await
    .unwrap();
    assert!(
        out.contains("Scanning infrastructure: changed, 3 lines (3 new)"),
        "{out}"
    );
    let all = exported(&runner(&srv, &env), &db, "Scanning infrastructure", &[]).await;
    // Core's download client sends its default User-Agent.
    let agent = picket_provider_sdk::user_agent();
    assert!(
        srv.seen()
            .iter()
            .all(|r| r.all("user-agent") == [agent.to_str().unwrap()])
    );
    let pair = |d: &str, l: &str| (d.to_owned(), l.to_owned());
    assert_eq!(
        all,
        [
            pair("2026-11-01T08:00:00.000000Z", "*.evil.example"),
            pair("2026-11-01T08:00:00.000000Z", "evil.example"),
            pair("2026-12-19T09:30:00.000000Z", "203.0.113.253"),
        ]
    );
}

/// Lists the files `/index` names, one per line, when that changed, and downloads each one whole at
/// every check. Its default files are a pattern.
struct Folder;

#[async_trait::async_trait]
impl picket_download::DownloadModule for Folder {
    fn id(&self) -> &'static str {
        "folder"
    }
    fn config_schema(&self) -> schemars::Schema {
        schemars::schema_for!(Value)
    }
    fn location(&self, _: &Value) -> String {
        "https://folder.example/".to_owned()
    }
    fn lists_files(&self) -> bool {
        true
    }
    fn default_files(&self) -> Vec<(String, Value)> {
        vec![("**/*.txt".to_owned(), json!({"format": "plain"}))]
    }
    fn normalize_config(&self, cfg: &Value) -> Result<picket_download::Normalized, String> {
        Ok(picket_download::Normalized {
            config: cfg.clone(),
            notice: None,
        })
    }
    async fn check(
        &self,
        ctx: &picket_download::Ctx,
        _: &Value,
        state: Option<&Value>,
        feeds: &[picket_download::FileCheck],
        _: &[String],
    ) -> Result<picket_download::ProviderCheck, picket_download::CheckError> {
        use picket_download::{CheckError, CheckOutcome, Listing, ProviderCheck, Req};
        let get = |path: &str| Req::get(format!("https://folder.example/{path}").parse().unwrap());
        let index = ctx.send(get("index")).await?;
        if !index.status.is_success() {
            return Err(picket_download::http::bad_status(&index));
        }
        let index = index.bytes_limited(1024).await?;
        let index = String::from_utf8(index.to_vec()).unwrap();
        let mut files = Vec::new();
        for f in feeds {
            let result = if index.lines().any(|l| l == f.file) {
                let file = ctx.stage(ctx.send(get(&f.file)).await?).await?;
                Ok(CheckOutcome::downloaded(file, None, ctx.now, Value::Null))
            } else {
                Err(CheckError::Missing)
            };
            files.push((f.file.clone(), result));
        }
        Ok(ProviderCheck {
            state: json!(index),
            files,
            listing: (state != Some(&json!(index))).then(|| Listing {
                files: index.lines().map(str::to_owned).collect(),
                whole: true,
                adds: false,
            }),
            ..Default::default()
        })
    }
}

/// A server of the files in `files`, by path, and a runner with the [`Folder`] module on it.
async fn folder(files: Arc<Mutex<BTreeMap<&'static str, &'static str>>>) -> (TestServer, Runner) {
    folder_on(move |seen| {
        let files = files.lock().unwrap();
        match seen.path.trim_start_matches('/') {
            "index" => Reply::ok(files.keys().map(|f| format!("{f}\n")).collect::<String>()),
            path => files
                .get(path)
                .map_or_else(|| Reply::status(404), |body| Reply::ok(*body)),
        }
    })
    .await
}

async fn folder_on(answer: impl Fn(&Seen) -> Reply + Send + Sync + 'static) -> (TestServer, Runner) {
    let srv = TestServer::start(&["folder.example"], answer).await;
    let mut modules = modules();
    Arc::make_mut(&mut modules.downloads)
        .register(Arc::new(Folder))
        .unwrap();
    let r = Runner::new(modules).with_http_options(picket_download::testkit::http_options(&srv));
    (srv, r)
}

/// The files of a listing that a pattern selects are collected, one listed later too, and
/// `--files-dir` holds what each has now.
#[tokio::test]
async fn collect_follows_patterns_and_keeps_the_files() {
    let files = Arc::new(Mutex::new(BTreeMap::from([
        ("a.txt", "one.example\n"),
        ("ips/b.txt", "192.0.2.1\n"),
        ("notes.md", "not a list\n"),
    ])));
    let (_srv, r) = folder(files.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let (db, kept) = (dir.path().join("x.sqlite"), dir.path().join("lists"));
    // The module's default files, which are a pattern.
    let cfg = write_json(dir.path(), "cfg.json", &json!({"config": {}}));
    let args = [
        "collect",
        "--module",
        "folder",
        "--config",
        s(&cfg),
        "--db",
        s(&db),
        "--files-dir",
        s(&kept),
    ];
    let read = |file: &str| std::fs::read_to_string(kept.join(file)).unwrap();

    let out = run(&r, &args).await.unwrap();
    assert!(out.contains("a.txt: changed, 1 lines (1 new)"), "{out}");
    assert!(out.contains("ips/b.txt: changed, 1 lines (1 new)"), "{out}");
    assert!(!out.contains("notes.md"), "{out}");
    assert_eq!(read("a.txt"), "one.example\n");
    assert_eq!(read("ips/b.txt"), "192.0.2.1\n");

    // One changes, one doesn't, and one is new. A name that leads out of the directory fails alone.
    {
        let mut files = files.lock().unwrap();
        files.insert("a.txt", "two.example\n");
        files.insert("c.txt", "three.example\n");
        files.insert("../d.txt", "four.example\n");
    }
    let out = run(&r, &args).await.unwrap();
    assert!(out.contains("a.txt: changed, 1 lines (1 new)"), "{out}");
    assert!(out.contains("ips/b.txt: unchanged, 1 lines (0 new)"), "{out}");
    assert!(out.contains("c.txt: changed, 1 lines (1 new)"), "{out}");
    assert!(
        out.contains("../d.txt: failed: cannot write it to the files directory"),
        "{out}"
    );
    assert_eq!(read("a.txt"), "two.example\n");
    assert_eq!(read("c.txt"), "three.example\n");
    assert!(!dir.path().join("d.txt").exists());
    let mut names: Vec<_> = std::fs::read_dir(&kept)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["a.txt", "c.txt", "ips"], "no partial copy is left");

    // One that was deleted there comes back, unchanged as it is.
    std::fs::remove_file(kept.join("c.txt")).unwrap();
    let out = run(&r, &args).await.unwrap();
    assert!(out.contains("c.txt: unchanged"), "{out}");
    assert_eq!(read("c.txt"), "three.example\n");

    // The source makes a directory of a file's name: the copy can't be made, and only that file fails.
    {
        let mut files = files.lock().unwrap();
        files.remove("c.txt");
        files.insert("c.txt/d.txt", "four.example\n");
    }
    for _ in 0..2 {
        let out = run(&r, &args).await.unwrap();
        let failed = "c.txt/d.txt: failed: cannot write it to the files directory";
        assert!(out.contains(failed) && out.contains("a.txt: unchanged"), "{out}");
    }
}

/// `check` takes a pattern too, and refuses an entry that is neither a file nor a pattern, and a
/// pattern for a module that can't list.
#[tokio::test]
async fn check_takes_a_pattern() {
    let files = BTreeMap::from([("a.txt", "one.example\n"), ("b.list", "two.example\n")]);
    let (_srv, r) = folder(Arc::new(Mutex::new(files))).await;
    let dir = tempfile::tempdir().unwrap();
    let check = async |module: &str, files: Value| {
        let cfg = json!({"config": {"url": "https://lists.example/domains.txt"}, "files": files});
        let cfg = write_json(dir.path(), "cfg.json", &cfg);
        let args = ["check", "--module", module, "--config", s(&cfg)];
        run(&r, &[&args[..], &["--stage-dir", s(dir.path())]].concat()).await
    };
    let out = check("folder", json!([{"match": "*.list", "format": "plain"}])).await;
    let out = out.unwrap();
    assert!(out.contains("file b.list: changed"), "{out}");
    assert!(!out.contains("a.txt"), "{out}");
    let e = check("folder", json!([{"format": "plain"}])).await.unwrap_err();
    assert!(e.contains("either a `file` or a `match`"), "{e}");
    let e = check("alphamountain_threat_1000", json!([{"match": "*"}]))
        .await
        .unwrap_err();
    assert!(e.contains("doesn't list its files"), "{e}");
}

/// Runs `collect` on the [`Folder`] module, with its database in `dir`.
async fn collect_folder(r: &Runner, dir: &std::path::Path, files: Value) -> Result<String, String> {
    let cfg = write_json(dir, "cfg.json", &json!({"config": {}, "files": files}));
    let db = dir.join("x.sqlite");
    let args = [
        "collect",
        "--module",
        "folder",
        "--config",
        s(&cfg),
        "--db",
        s(&db),
    ];
    run(r, &args).await
}

/// An edit of the patterns applies though the source's listing hasn't changed since, and one that reads
/// a file the database has in another format is refused before any request.
#[tokio::test]
async fn collect_follows_an_edit_of_the_patterns() {
    let files = BTreeMap::from([("a.txt", "one.example\n"), ("b.list", "two.example\n")]);
    let (srv, r) = folder(Arc::new(Mutex::new(files))).await;
    let dir = tempfile::tempdir().unwrap();
    let entry = |glob: &str, format: &str| json!([{"match": glob, "format": format}]);
    let out = collect_folder(&r, dir.path(), entry("*.txt", "plain"))
        .await
        .unwrap();
    assert!(out.contains("a.txt: changed") && !out.contains("b.list"), "{out}");
    let out = collect_folder(&r, dir.path(), entry("*", "plain")).await.unwrap();
    assert!(
        out.contains("a.txt: unchanged") && out.contains("b.list: changed"),
        "{out}"
    );
    let asked = srv.seen().len();
    let e = collect_folder(&r, dir.path(), entry("*", "hosts"))
        .await
        .unwrap_err();
    assert!(e.contains("is kept as plain in the database"), "{e}");
    assert_eq!(srv.seen().len(), asked);
}

/// A file listed while the first files download is kept for the next run: the module's state then says
/// that it is listed, so a later check wouldn't name it again. The run doesn't go on for as long as the
/// source lists another file.
#[tokio::test]
async fn collect_takes_files_listed_during_a_run() {
    let lists = std::sync::atomic::AtomicUsize::new(0);
    let (_srv, r) = folder_on(move |seen| {
        if seen.path != "/index" {
            return Reply::ok("one.example\n");
        }
        let n = lists.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Reply::ok(["a.txt\n", "a.txt\nb.txt\n", "a.txt\nb.txt\nc.txt\n"][n.min(2)])
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let collect = || collect_folder(&r, dir.path(), json!([{"match": "*", "format": "plain"}]));
    let out = collect().await.unwrap();
    assert!(
        out.contains("a.txt: changed") && out.contains("b.txt: found"),
        "{out}"
    );
    assert!(!out.contains("b.txt: changed"), "{out}");
    let out = collect().await.unwrap();
    assert!(
        !out.contains("b.txt: found"),
        "it is known since the first run: {out}"
    );
    for file in ["b.txt", "c.txt"] {
        assert!(out.contains(&format!("{file}: changed")), "{out}");
    }
}

/// A pattern also selects the one file of a source that lists none.
#[tokio::test]
async fn collect_takes_a_single_file_by_a_pattern() {
    let srv = TestServer::start(&["lists.example"], |seen| {
        if seen.path != "/all.tar" {
            return Reply::ok("one.example\n");
        }
        if seen.header("if-none-match") == Some("\"v1\"") {
            return Reply::status(304);
        }
        let member: (&[u8], u8, &[u8]) = (b"b.txt", 0, b"two.example\n");
        Reply::ok(picket_provider_sdk::testkit::tar(&[member])).header("etag", "\"v1\"")
    })
    .await;
    let r = Runner::new(modules()).with_http_options(picket_download::testkit::http_options(&srv));
    let dir = tempfile::tempdir().unwrap();
    let config = |url: &str| {
        let config = json!({"config": {"url": url, "archive": "auto"},
                            "files": [{"match": "*", "format": "plain"}]});
        write_json(dir.path(), "cfg.json", &config)
    };
    let db = dir.path().join("x.sqlite");
    // An archive that hasn't changed gives no listing either, and isn't a source of one file.
    let cfg = config("https://lists.example/all.tar");
    let args = ["collect", "--module", "http", "--config", s(&cfg), "--db", s(&db)];
    for outcome in ["b.txt: changed, 1 lines", "b.txt: unchanged"] {
        let out = run(&r, &args).await.unwrap();
        assert!(out.contains(outcome) && !out.contains("response"), "{out}");
    }
    // Another source: the files of the one before aren't its own, also when their history is imported.
    config("https://lists.example/a.txt");
    let old = dir.path().join("old.txt");
    std::fs::write(&old, "two.example\n").unwrap();
    let import = [
        "import",
        "--db",
        s(&db),
        "--file",
        "b.txt",
        "--format",
        "plain",
        "--first-seen",
        "2026-01-01",
        s(&old),
    ];
    for outcome in ["response: changed, 1 lines", "response: unchanged"] {
        let out = run(&r, &args).await.unwrap();
        assert!(out.contains(outcome) && !out.contains("b.txt"), "{out}");
        run(&r, &import).await.unwrap();
    }

    // The provider's names can't reach the database.
    let asked = srv.seen().len();
    let e = run(&r, &[&args[..], &["--files-dir", s(dir.path())]].concat())
        .await
        .unwrap_err();
    assert!(e.contains("--files-dir holds the database"), "{e}");
    assert_eq!(srv.seen().len(), asked);
}

/// The members of an archive that a pattern selects are extracted to the files directory, with the one
/// download that names them. It is downloaded again only once it changes or a pattern is edited.
#[tokio::test]
async fn collect_takes_members_of_an_archive() {
    let srv = TestServer::start(&["lists.example"], |seen| {
        if seen.header("if-none-match") == Some("\"v1\"") {
            return Reply::status(304);
        }
        let members: [(&[u8], u8, &[u8]); 2] =
            [(b"a.txt", 0, b"one.example\n"), (b"b.list", 0, b"two.example\n")];
        Reply::ok(picket_provider_sdk::testkit::tar(&members)).header("etag", "\"v1\"")
    })
    .await;
    let r = Runner::new(modules()).with_http_options(picket_download::testkit::http_options(&srv));
    let dir = tempfile::tempdir().unwrap();
    let (db, kept) = (dir.path().join("x.sqlite"), dir.path().join("lists"));
    let collect = async |globs: &[&str]| {
        let files: Vec<_> = globs
            .iter()
            .map(|g| json!({"match": g, "format": "plain"}))
            .collect();
        let config = json!({"url": "https://lists.example/all.tar", "archive": "tar"});
        let cfg = write_json(dir.path(), "cfg.json", &json!({"config": config, "files": files}));
        let args = ["collect", "--module", "http", "--config", s(&cfg), "--db", s(&db)];
        let asked = srv.seen().len();
        let out = run(&r, &[&args[..], &["--files-dir", s(&kept)]].concat())
            .await
            .unwrap();
        let conditional = |seen: &&Seen| seen.header("if-none-match").is_some();
        let seen = &srv.seen()[asked..];
        let not_modified = seen.iter().filter(conditional).count();
        (out, seen.len() - not_modified, not_modified)
    };
    let (out, downloads, _) = collect(&["*.txt"]).await;
    assert!(out.contains("a.txt: changed") && !out.contains("b.list"), "{out}");
    assert_eq!(downloads, 1);
    let (out, downloads, not_modified) = collect(&["*.txt"]).await;
    assert!(out.contains("a.txt: unchanged"), "{out}");
    assert_eq!((downloads, not_modified), (0, 1));

    // The archive is the one of before, but another of its members is wanted.
    let (out, downloads, _) = collect(&["*.txt", "*.list"]).await;
    assert!(out.contains("b.list: changed"), "{out}");
    assert_eq!(downloads, 1);
    assert_eq!(
        std::fs::read_to_string(kept.join("b.list")).unwrap(),
        "two.example\n"
    );
    assert_eq!(collect(&["*.txt", "*.list"]).await.1, 0);
}

/// A failed first listing is said, though there is no file yet to say it of.
#[tokio::test]
async fn collect_says_that_the_listing_failed() {
    let (_srv, r) = folder_on(|_| Reply::status(500)).await;
    let dir = tempfile::tempdir().unwrap();
    let out = collect_folder(&r, dir.path(), json!([{"match": "*", "format": "plain"}]))
        .await
        .unwrap();
    assert!(out.contains("failed: the server answered HTTP 500"), "{out}");
}

/// A module that calls a file unchanged keeps the lines of one collected before, and fails one that never
/// was, or whose copy is gone from the files directory.
#[tokio::test]
async fn collect_fails_an_unchanged_file_that_it_does_not_have() {
    let offered = Arc::new(Mutex::new("a.txt\n"));
    let lists = offered.clone();
    let srv = TestServer::start(&["folder.example"], move |seen| {
        Reply::ok(if seen.path == "/index" {
            *lists.lock().unwrap()
        } else {
            "one.example\n"
        })
    })
    .await;
    let mut modules = modules();
    Arc::make_mut(&mut modules.downloads)
        .register(Arc::new(Recent))
        .unwrap();
    let r = Runner::new(modules).with_http_options(picket_download::testkit::http_options(&srv));
    let dir = tempfile::tempdir().unwrap();
    let (db, kept) = (dir.path().join("x.sqlite"), dir.path().join("lists"));
    let files = json!([{"file": "a.txt", "format": "plain"}, {"file": "b.txt", "format": "plain"}]);
    let cfg = write_json(dir.path(), "cfg.json", &json!({"config": {}, "files": files}));
    let args = [
        "collect",
        "--module",
        "recent",
        "--config",
        s(&cfg),
        "--db",
        s(&db),
    ];
    let args = [&args[..], &["--files-dir", s(&kept)]].concat();
    let out = run(&r, &args).await.unwrap();
    assert!(out.contains("a.txt: changed"), "{out}");
    assert!(out.contains("b.txt: failed: nothing downloaded yet"), "{out}");
    // It isn't a failed check, which would put off the next one and keep its SQS messages.
    let failures = "SELECT failures FROM provider";
    let failures: i64 = rusqlite::Connection::open(&db)
        .unwrap()
        .query_row(failures, [], |r| r.get(0))
        .unwrap();
    assert_eq!(failures, 0);
    *offered.lock().unwrap() = "";
    let out = run(&r, &args).await.unwrap();
    assert!(out.contains("a.txt: unchanged"), "{out}");
    std::fs::remove_file(kept.join("a.txt")).unwrap();
    let out = run(&r, &args).await.unwrap();
    assert!(out.contains("a.txt: failed: nothing downloaded yet"), "{out}");
    // `check` has no earlier download at all.
    let args = ["check", "--module", "recent", "--config", s(&cfg)];
    let e = run(&r, &args).await.unwrap_err();
    assert!(e.contains("2 of 2 files failed"), "{e}");
}

/// Offers only the files that `/index` names now.
struct Recent;

#[async_trait::async_trait]
impl picket_download::DownloadModule for Recent {
    fn id(&self) -> &'static str {
        "recent"
    }
    fn config_schema(&self) -> schemars::Schema {
        schemars::schema_for!(Value)
    }
    fn location(&self, _: &Value) -> String {
        "https://folder.example/".to_owned()
    }
    fn lists_files(&self) -> bool {
        true
    }
    fn normalize_config(&self, cfg: &Value) -> Result<picket_download::Normalized, String> {
        Folder.normalize_config(cfg)
    }
    async fn check(
        &self,
        ctx: &picket_download::Ctx,
        _: &Value,
        _: Option<&Value>,
        feeds: &[picket_download::FileCheck],
        _: &[String],
    ) -> Result<picket_download::ProviderCheck, picket_download::CheckError> {
        use picket_download::{CheckOutcome, ProviderCheck, Req};
        let get = |path: &str| Req::get(format!("https://folder.example/{path}").parse().unwrap());
        let index = ctx.send(get("index")).await?.bytes_limited(1024).await?;
        let index = String::from_utf8(index.to_vec()).unwrap();
        let offered = index.lines().map(str::to_owned).collect();
        let (mut check, changed) = ProviderCheck::of_changed(feeds, offered);
        for f in changed {
            let file = ctx.stage(ctx.send(get(&f.file)).await?).await?;
            let outcome = CheckOutcome::downloaded(file, None, ctx.now, Value::Null);
            check.files.push((f.file.clone(), Ok(outcome)));
        }
        Ok(check)
    }
}
