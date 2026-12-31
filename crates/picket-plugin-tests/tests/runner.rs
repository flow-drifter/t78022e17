//! `picket-provider-run` with a plugin in place of a linked module.
#![allow(clippy::unwrap_used, clippy::expect_used, reason = "test code")]

mod common;

use std::ffi::OsString;
use std::sync::Arc;

use picket_provider_run::{Command, Runner};
use picket_provider_sdk::testkit::{Reply, Staging, TestServer};
use serde_json::json;

#[tokio::test]
async fn it_runs_a_plugin() {
    let server = TestServer::start(&["lists.example"], |seen| {
        assert_eq!(seen.header("x-key"), Some("the key"));
        Reply::ok("one.example\ntwo.example\n")
    })
    .await;
    let runner = Runner::new(Default::default())
        .with_http_options(picket_download::testkit::http_options(&server))
        .with_env(Arc::new(|name| {
            (name == "PICKET_SECRET_KEY").then(|| OsString::from("the key"))
        }));
    let dir = Staging::new();
    let config = dir.path().join("cfg.json");
    let settings = json!({
        "config": {"url": "https://lists.example/list.txt", "headers": {"X-Key": "${secret:key}"}},
        "files": [{"file": "response", "format": "plain"}],
    });
    std::fs::write(&config, settings.to_string()).unwrap();
    let run = async |command| {
        let mut out = Vec::new();
        let done = runner.run(command, &mut out).await;
        done.map(|()| String::from_utf8(out).unwrap())
            .map_err(|e| format!("{e:#}"))
    };
    let check = |name: &str| Command::Check {
        module: common::link(name).display().to_string(),
        config: config.clone(),
        stage_dir: Some(dir.path().to_owned()),
    };
    let out = run(check("http")).await.unwrap();
    assert!(out.contains("file response: changed"), "{out}");
    assert!(out.contains("(24 bytes, 2 lines)"), "{out}");

    let collect = Command::Collect {
        module: common::link("http").display().to_string(),
        config: config.clone(),
        db: dir.path().join("lines.sqlite"),
        files_dir: None,
        every: None,
    };
    let out = run(collect).await.unwrap();
    assert!(out.contains("response"), "{out}");

    let e = run(check("text")).await.unwrap_err();
    assert!(e.contains("the file isn't a Picket plugin"), "{e}");
}
