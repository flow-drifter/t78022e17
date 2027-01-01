//! `alphamountain_threat_1000` against a local HTTPS server with the recorded CSV.

use serde_json::json;

use super::*;
use picket_provider_sdk::testkit::{Reply, Seen, Staging, TestServer};

const CSV: &str = include_str!("list.csv");
const HOST: &str = "files.alphamountain.ai";

/// The provider's one file, `community-threat-1000`.
async fn check1(
    ctx: &Ctx,
    cfg: &serde_json::Value,
    last: Option<&LastRun>,
) -> Result<CheckOutcome, CheckError> {
    let feeds = [FileCheck {
        file: FILE.into(),
        last: last.cloned(),
    }];
    let pc = Module.check(ctx, cfg, None, &feeds, &[]).await?;
    pc.files.into_iter().next().unwrap().1
}

#[tokio::test]
async fn converts_and_answers_304() {
    let srv = TestServer::start(&[HOST], |s: &Seen| {
        if s.header("if-none-match") == Some("\"am1\"") {
            return Reply::status(304);
        }
        Reply::ok(CSV)
            .header("content-type", "text/csv")
            .header("etag", "\"am1\"")
            .header("last-modified", "Fri, 20 Nov 2026 06:00:00 GMT")
    })
    .await;
    let d = Staging::new();
    let ctx = || Ctx::new(srv.client(), "am", d.path(), 1 << 20, Default::default());
    let cfg = json!({});
    let out = check1(&ctx(), &cfg, None).await.unwrap();
    let last = match out {
        CheckOutcome::Changed {
            file,
            version,
            state,
            updated_at,
            ..
        } => {
            assert_eq!(version, "\"am1\"");
            assert_eq!(updated_at, "2026-11-20T06:00:00Z".parse::<Timestamp>().unwrap());
            let text = std::fs::read_to_string(file.path()).unwrap();
            let names: Vec<&str> = text.lines().filter(|l| !l.starts_with('#')).collect();
            assert_eq!(
                names,
                vec![
                    "malware-dropper.example",
                    "phish-login.example",
                    "quoted-host.example",
                    "borderline.example",
                    "not a hostname"
                ],
                "the plain parser rejects and counts the bad name"
            );
            assert_eq!(state["csv"]["rejected_cells"], 1);
            LastRun {
                updated_at,
                version,
                state,
            }
        }
        o => panic!("{o:?}"),
    };
    let out = check1(&ctx(), &cfg, Some(&last)).await.unwrap();
    assert!(matches!(out, CheckOutcome::Unchanged { .. }), "{out:?}");
    // A new minimum converts again, without the validators.
    let out = check1(&ctx(), &json!({"min_risk_score": 9.0}), Some(&last))
        .await
        .unwrap();
    match out {
        CheckOutcome::Changed { file, .. } => {
            let text = std::fs::read_to_string(file.path()).unwrap();
            assert_eq!(text.lines().filter(|l| !l.starts_with('#')).count(), 3);
        }
        o => panic!("{o:?}"),
    }
    assert!(Module.normalize_config(&json!({"min_risk_score": 11})).is_err());
    assert!(
        Module
            .normalize_config(&json!({"url": "http://x.example/a.csv"}))
            .is_err()
    );
    // README §2 Secrets: no user info in the configurable URL (it uses check_url).
    let e = Module
        .normalize_config(&json!({"url": "https://u:${secret:pw}@x.example/a.csv"}))
        .unwrap_err();
    assert!(e.contains("use a header with a secret"), "{e}");
    // providers.md §3: one file, `community-threat-1000`, which `files` selects by default; no
    // file name is empty.
    assert!(
        Module
            .check_file(&json!({}), "community-threat-1000", false)
            .is_ok()
    );
    assert!(Module.check_file(&json!({}), "x", false).is_err());
    let e = Module.check_file(&json!({}), "", false).unwrap_err();
    assert!(e.contains("community-threat-1000"), "{e}");
    assert_eq!(Module.default_files()[0].0, "community-threat-1000");
    assert_eq!(Module.location(&json!({})), DEFAULT_URL);
    let feeds = [FileCheck {
        file: "other".into(),
        last: None,
    }];
    let pc = Module.check(&ctx(), &json!({}), None, &feeds, &[]).await.unwrap();
    assert!(pc.files[0].1.is_err(), "another file fails");
}

#[tokio::test]
async fn a_retry_after_pauses_the_provider() {
    let srv = TestServer::start(&[HOST], |_: &Seen| {
        Reply::status(503).header("retry-after", "7200")
    })
    .await;
    let d = Staging::new();
    let ctx = Ctx::new(srv.client(), "am", d.path(), 1 << 20, Default::default());
    for _ in 0..2 {
        let out = check1(&ctx, &json!({}), None).await;
        assert!(matches!(out, Err(CheckError::RateLimited { .. })), "{out:?}");
    }
    assert_eq!(srv.seen().len(), 1, "nothing is sent during the cooldown");
    assert!(ctx.take_cooldown().is_some());
    assert_ne!(
        Module.pause_scope(&json!({})),
        Module.pause_scope(&json!({"url": "https://mirror.example/list.csv"}))
    );
}

/// A 304 counts only from the redirect target that gave the validators: another file's says nothing about
/// this list. The same target stays one cheap 304.
#[tokio::test]
async fn validators_belong_to_the_final_redirect_target() {
    let target = std::sync::Arc::new(std::sync::Mutex::new("/a.csv"));
    let srv = TestServer::start(&[HOST], {
        let target = target.clone();
        move |s: &Seen| {
            if s.path == "/entry.csv" {
                return Reply::status(302).header("location", *target.lock().unwrap());
            }
            if s.header("if-modified-since").is_some() {
                return Reply::status(304);
            }
            let name = s.path.trim_matches('/').replace(".csv", "");
            Reply::ok(format!("hostname,risk_score,more_info\n{name}.example,9.0,x\n"))
                .header("last-modified", "Fri, 20 Nov 2026 06:00:00 GMT")
        }
    })
    .await;
    let d = Staging::new();
    let ctx = Ctx::new(srv.client(), "am", d.path(), 1 << 20, Default::default());
    let cfg = json!({"url": format!("https://{HOST}/entry.csv")});
    let mut last = None;
    for (to, name) in [("/a.csv", "a.example"), ("/b.csv", "b.example")] {
        *target.lock().unwrap() = to;
        let out = check1(&ctx, &cfg, last.as_ref()).await.unwrap();
        let CheckOutcome::Changed {
            file,
            version,
            state,
            updated_at,
            ..
        } = out
        else {
            panic!("{to}: {out:?}");
        };
        assert!(
            std::fs::read_to_string(file.path()).unwrap().contains(name),
            "{to}"
        );
        last = Some(LastRun {
            updated_at,
            version,
            state,
        });
        srv.clear();
        let same = check1(&ctx, &cfg, last.as_ref()).await.unwrap();
        assert!(
            matches!(
                same,
                CheckOutcome::Unchanged {
                    method: "conditional",
                    ..
                }
            ),
            "{to}: {same:?}"
        );
        assert_eq!(srv.seen().len(), 2, "the redirect and its 304");
    }
    // State from before the target was kept: one plain download of the same list, which keeps it.
    let mut old = last.unwrap();
    old.state.as_object_mut().unwrap().remove("target_hash").unwrap();
    let out = check1(&ctx, &cfg, Some(&old)).await.unwrap();
    let CheckOutcome::Unchanged {
        state: Some(state), ..
    } = out
    else {
        panic!("{out:?}");
    };
    assert!(state["target_hash"].is_string(), "{state}");
}

/// A 304 that nothing was asked with confirms nothing: a list without validators is always read whole.
#[tokio::test]
async fn a_304_without_a_validator_confirms_nothing() {
    let served = std::sync::atomic::AtomicBool::new(false);
    let srv = TestServer::start(&[HOST], move |_: &Seen| {
        if served.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return Reply::status(304);
        }
        Reply::ok("hostname,risk_score,more_info\na.example,9.0,x\n")
    })
    .await;
    let d = Staging::new();
    let ctx = Ctx::new(srv.client(), "am", d.path(), 1 << 20, Default::default());
    let CheckOutcome::Changed {
        version,
        state,
        updated_at,
        ..
    } = check1(&ctx, &json!({}), None).await.unwrap()
    else {
        panic!("a first list");
    };
    let last = LastRun {
        updated_at,
        version,
        state,
    };
    check1(&ctx, &json!({}), Some(&last)).await.unwrap_err();
}
